use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;

use crate::{policy, Cli, Commands, Parser, Result, Target};

#[cfg(target_arch = "aarch64")]
mod assets {
    pub const LOADER: &[u8] =
        include_bytes!("../secimport/backends/ebpf/bin/aarch64/secimport-loader");
    pub const SHIM: &[u8] =
        include_bytes!("../secimport/backends/ebpf/bin/aarch64/libsecimport_sdt.so");
    pub const BPF: &[u8] = include_bytes!("../secimport/backends/ebpf/secimport.aarch64.bpf.o");
    pub const AUDIT_ARCH: u32 = 0xc00000b7;
}
#[cfg(target_arch = "x86_64")]
mod assets {
    pub const LOADER: &[u8] =
        include_bytes!("../secimport/backends/ebpf/bin/x86_64/secimport-loader");
    pub const SHIM: &[u8] =
        include_bytes!("../secimport/backends/ebpf/bin/x86_64/libsecimport_sdt.so");
    pub const BPF: &[u8] = include_bytes!("../secimport/backends/ebpf/secimport.x86_64.bpf.o");
    pub const AUDIT_ARCH: u32 = 0xc000003e;
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
extern "C" fn interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

// Wake up on either child's exit. Keep the original bounded polling path
// for containers that don't permit pidfd_open.
fn pidfd(child: &Child) -> Option<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) } as RawFd;
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

fn wait_for_exit<const N: usize>(watch: [&Option<OwnedFd>; N]) -> io::Result<()> {
    let mut fds = [libc::pollfd {
        fd: -1,
        events: libc::POLLIN,
        revents: 0,
    }; N];
    for (slot, fd) in fds.iter_mut().zip(watch) {
        let Some(fd) = fd else {
            std::thread::sleep(Duration::from_millis(20));
            return Ok(());
        };
        slot.fd = fd.as_raw_fd();
    }
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 100) } < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    Ok(())
}

fn status_code(s: ExitStatus) -> i32 {
    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(1))
}

struct Session {
    dir: TempDir,
    output: PathBuf,
    policy: bool,
    action: &'static str,
    seccomp: bool,
}

impl Session {
    fn new(
        output: PathBuf,
        policy_file: Option<&Path>,
        action: &'static str,
        seccomp: bool,
    ) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("secimport-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let root = dir.path();
        let names = policy::syscall_names()?;
        let mut mapping = Vec::new();
        for (number, name) in &names {
            writeln!(mapping, "{number} {name}")?;
        }
        fs::write(root.join("names"), mapping)?;
        if let Some(path) = policy_file {
            check_output(&output, path)?;
            let (allow, union) = policy::read_allowlist(path, &names)?;
            fs::write(root.join("allow"), allow)?;
            if seccomp {
                fs::write(root.join("filter"), filter(&union)?)?;
            }
        }
        fs::write(root.join("loader"), assets::LOADER)?;
        fs::set_permissions(root.join("loader"), fs::Permissions::from_mode(0o700))?;
        fs::write(root.join("probe.so"), assets::SHIM)?;
        fs::write(root.join("kernel.o"), assets::BPF)?;
        fs::write(
            root.join("guest.py"),
            include_str!("../secimport/backends/ebpf/runner.py"),
        )?;
        Ok(Self {
            dir,
            output,
            policy: policy_file.is_some(),
            action,
            seccomp,
        })
    }

    fn loader(&self, pid: u32, shim: bool) -> Result<Command> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err("PID must be a positive Linux process ID".into());
        }
        let tracing = Path::new("/sys/kernel/tracing");
        if tracing.is_dir()
            && !tracing.join("events").exists()
            && !Path::new("/sys/kernel/debug/tracing/events").exists()
        {
            let mounted = Command::new("mount")
                .args([
                    "-t",
                    "tracefs",
                    "-o",
                    "ro",
                    "tracefs",
                    "/sys/kernel/tracing",
                ])
                .status()?;
            if !mounted.success() {
                return Err("tracefs is unavailable; mount it in the tracer's namespace".into());
            }
        }
        let root = self.dir.path();
        let path = if shim {
            root.join("probe.so")
        } else {
            static_probes(pid)?
        };
        let mut cmd = Command::new(root.join("loader"));
        cmd.arg("--object")
            .arg(root.join("kernel.o"))
            .arg("--pid")
            .arg(pid.to_string())
            .arg("--usdt")
            .arg(path)
            .arg("--mode")
            .arg(if self.policy { "sandbox" } else { "trace" })
            .arg("--action")
            .arg(self.action)
            .arg("--names")
            .arg(root.join("names"))
            .arg("--output")
            .arg(&self.output);
        if self.policy {
            cmd.arg("--allow").arg(root.join("allow"));
        }
        if shim {
            cmd.arg("--context");
        }
        bind_to_supervisor(&mut cmd);
        Ok(cmd)
    }

    fn launch(&self, mut target: Target, json: bool) -> Result<(i32, Option<i32>)> {
        target.entrypoint = target.entrypoint.or(target.script);
        if let Some(path) = &target.entrypoint {
            check_output(&self.output, path)?;
        }
        let (mut host, guest) = UnixStream::pair()?;
        let guest_fd = guest.as_raw_fd();
        let root = self.dir.path();
        let mut command = Command::new(&target.python_interpreter);
        command
            .args(["-I", "-S", "-B"])
            .arg(root.join("guest.py"))
            .arg(root.join("probe.so"))
            .arg(if self.seccomp {
                root.join("filter")
            } else {
                PathBuf::new()
            })
            .arg(target.entrypoint.unwrap_or_default());
        if json {
            command.stdout(Stdio::from(std::io::stderr().as_fd().try_clone_to_owned()?));
        }
        // Only the guest copy of the socket survives exec. The application inherits
        // its original stdin/stdout, including terminal settings for interactive runs.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(guest_fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        bind_to_supervisor(&mut command);
        let mut child = Process(command.spawn()?);
        drop(guest);
        let mut kind = [0; 1];
        host.set_read_timeout(Some(Duration::from_secs(30)))?;
        host.read_exact(&mut kind)
            .map_err(|e| format!("Python failed to initialize its probes: {e}"))?;
        if kind != *b"P" {
            return Err("invalid probe handshake".into());
        }
        let mut tracer = Process(
            self.loader(child.0.id(), true)?
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let mut stdout = tracer.0.stdout.take().ok_or("missing loader status pipe")?;
        ready(stdout.as_raw_fd())?;
        let mut message = [0; 9];
        stdout
            .read_exact(&mut message)
            .map_err(|e| format!("tracer failed to attach: {e}"))?;
        if &message != b"ATTACHED\n" {
            return Err("invalid tracer readiness message".into());
        }
        let app_fd = pidfd(&child.0);
        let loader_fd = pidfd(&tracer.0);
        host.write_all(b"G")?;
        drop(host);
        let status = loop {
            if let Some(s) = child.0.try_wait()? {
                break s;
            }
            if INTERRUPTED.load(Ordering::Relaxed) {
                child.0.kill()?;
                break child.0.wait()?;
            }
            if tracer.0.try_wait()?.is_some() {
                if let Some(s) = child.0.try_wait()? {
                    break s;
                }
                return Err("tracer exited while the application was running".into());
            }
            wait_for_exit([&app_fd, &loader_fd])?;
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(s) = tracer.0.try_wait()? {
                if !s.success() {
                    return Err(format!("tracer failed: {s}").into());
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err("tracer timed out writing its summary".into());
            }
            wait_for_exit([&loader_fd])?;
        }
        let code = if INTERRUPTED.load(Ordering::Relaxed) {
            130
        } else {
            status_code(status)
        };
        Ok((code, status.signal()))
    }
}

fn bind_to_supervisor(command: &mut Command) {
    let parent = std::process::id();
    // Both calls are async-signal-safe on Linux. Recheck the parent to cover
    // death between fork and prctl. No allocations occur after fork.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

fn attached_status(mut command: Command) -> Result<i32> {
    let mut tracer = Process(command.spawn()?);
    loop {
        if let Some(status) = tracer.0.try_wait()? {
            return Ok(status_code(status));
        }
        if INTERRUPTED.swap(false, Ordering::Relaxed) {
            // The loader drains its ring buffer and writes its footer on SIGTERM.
            unsafe { libc::kill(tracer.0.id() as i32, libc::SIGTERM) };
            tracer.0.wait()?;
            return Ok(130);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn ready(fd: RawFd) -> Result<()> {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut poll, 1, 60_000) };
    if n < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if n == 0 {
        return Err("tracer attach timed out".into());
    }
    Ok(())
}

fn check_output(output: &Path, input: &Path) -> Result<()> {
    let metadata = fs::metadata(input)?;
    if policy::canonical_destination(output)? == input.canonicalize()?
        || fs::metadata(output)
            .is_ok_and(|m| m.dev() == metadata.dev() && m.ino() == metadata.ino())
    {
        return Err(format!("output aliases input {}", input.display()).into());
    }
    Ok(())
}

fn static_probes(pid: u32) -> Result<PathBuf> {
    let root = PathBuf::from(format!("/proc/{pid}"));
    for line in fs::read_to_string(root.join("maps"))?.lines() {
        let Some((_, path)) = line.split_once(" /") else {
            continue;
        };
        let basename = path.rsplit('/').next().unwrap_or("");
        if line
            .split_whitespace()
            .nth(1)
            .is_some_and(|p| p.contains('x'))
            && basename.starts_with("libpython")
            && basename.contains(".so")
        {
            return Ok(root.join("root").join(path));
        }
    }
    Ok(root.join("exe"))
}

// Classic BPF over Linux struct seccomp_data: architecture at offset 4 and
// syscall number at offset 0. Any unmatched architecture or number kills
// the process before the kernel executes the operation.
fn filter(allowed: &BTreeSet<u32>) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut insn = |code: u16, jt: u8, jf: u8, k: u32| {
        bytes.extend(code.to_ne_bytes());
        bytes.extend([jt, jf]);
        bytes.extend(k.to_ne_bytes());
    };
    const KILL: u32 = 0x8000_0000;
    const ALLOW: u32 = 0x7fff_0000;
    insn(0x20, 0, 0, 4);
    insn(0x15, 1, 0, assets::AUDIT_ARCH);
    insn(0x06, 0, 0, KILL);
    insn(0x20, 0, 0, 0);
    for id in allowed {
        insn(0x15, 0, 1, *id);
        insn(0x06, 0, 0, ALLOW);
    }
    insn(0x06, 0, 0, KILL);
    if bytes.len() / 8 > 4096 {
        return Err("policy exceeds the kernel instruction limit".into());
    }
    Ok(bytes)
}

pub fn dispatch(command: Commands, out: &crate::output::Output) -> Result<i32> {
    // Children receive their normal signal disposition on exec.
    unsafe {
        libc::signal(libc::SIGINT, interrupt as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, interrupt as *const () as libc::sighandler_t);
    }
    match command {
        Commands::Trace(t) => {
            let session = Session::new(t.trace_log_file, None, "none", false)?;
            let status = session.launch(t.target, out.json)?;
            out.finished(&session.output, status, true)
        }
        Commands::TracePid {
            pid,
            trace_log_file,
        } => {
            let session = Session::new(trace_log_file, None, "none", false)?;
            let status = attached_status(session.loader(pid, false)?)?;
            out.finished(&session.output, (status, None), true)
        }
        Commands::Run(r) => {
            if r.stop_on_violation && r.kill_on_violation {
                return Err("choose one violation action".into());
            }
            let mut path = r.policy;
            if path.extension().is_some_and(|v| v == "bt") {
                path.set_file_name("policy.yaml");
            }
            let action = if r.kill_on_violation {
                "kill"
            } else if r.stop_on_violation {
                "stop"
            } else {
                "none"
            };
            let session = Session::new(r.sandbox_logfile, Some(&path), action, r.seccomp)?;
            let status = match r.pid {
                Some(pid) => attached_status(session.loader(pid, false)?).map(|code| (code, None)),
                None => session.launch(r.target, out.json),
            }?;
            out.finished(&session.output, status, false)
        }
        Commands::Interactive => {
            if out.json {
                return Err("use trace, build and run separately for JSON".into());
            }
            for args in [
                ["secimport", "trace"],
                ["secimport", "build"],
                ["secimport", "run"],
            ] {
                let mut cli = Cli::parse_from(args);
                cli.output = out.clone();
                let code = crate::dispatch(cli)?;
                if code != 0 {
                    return Ok(code);
                }
            }
            Ok(0)
        }
        Commands::Demo { example } => crate::demo::run(Some(example), out),
        Commands::Doctor => crate::demo::run(None, out),
        Commands::Build(_) | Commands::Report { .. } => unreachable!(),
    }
}
