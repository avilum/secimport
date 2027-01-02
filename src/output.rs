use crate::{policy, Result};
use clap::Args;
use serde_json::json;
use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::Path;

#[derive(Args, Default, Clone)]
pub struct Output {
    /// Print a JSON result on stdout. Script stdout goes to stderr.
    #[arg(long, global = true, conflicts_with = "quiet")]
    pub json: bool,
    /// Suppress summaries. Keep errors and live violation warnings.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,
    /// Include syscall names in the module report.
    #[arg(short, long, global = true)]
    pub verbose: bool,
    /// Disable terminal colors.
    #[arg(long, global = true)]
    no_color: bool,
}

fn capability(name: &str) -> &'static str {
    match name {
        "socket" | "socketpair" | "connect" | "bind" | "listen" | "accept" | "accept4"
        | "sendto" | "recvfrom" | "sendmsg" | "recvmsg" => "Network / IPC",
        "execve" | "execveat" => "Execution",
        "fork" | "vfork" | "clone" | "clone3" => "Process / thread",
        "open" | "openat" | "openat2" | "creat" | "rename" | "renameat" | "renameat2"
        | "unlink" | "unlinkat" | "newfstatat" | "getdents64" | "statx" | "chmod" | "fchmod"
        | "truncate" | "ftruncate" => "Filesystem",
        "read" | "write" | "readv" | "writev" => "I/O",
        "mmap" | "munmap" | "mprotect" | "brk" => "Memory",
        _ => "Other",
    }
}

fn safe(value: &str) -> String {
    value.chars().flat_map(|c| c.escape_debug()).collect()
}

impl Output {
    pub fn heading(&self, text: &str, terminal: bool) -> String {
        if terminal && !self.no_color && std::env::var_os("NO_COLOR").is_none() {
            format!("\x1b[1;36m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    pub fn built(&self, path: &Path, summary: &policy::BuildSummary) {
        if self.json {
            println!(
                "{}",
                json!({"policy":path,"modules":summary.modules,"unique_syscalls":summary.unique_syscalls})
            );
        } else if !self.quiet {
            eprintln!(
                "{}  {}  ·  {} modules  ·  {} unique syscalls",
                self.heading("Created", std::io::stderr().is_terminal()),
                safe(&path.to_string_lossy()),
                summary.modules,
                summary.unique_syscalls
            );
            if self.verbose {
                for (module, info) in &summary.policy.modules {
                    let names = info
                        .syscall_allowlist
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    eprintln!("  {}  {names}", safe(module));
                }
            }
            eprintln!("Review the policy before running your app.");
        }
    }

    pub fn report(&self, log: &Path, compare: Option<&Path>) -> Result<()> {
        let mut data = policy::records(log)?;
        if let Some(path) = compare {
            let before = policy::records(path)?;
            data.modules.retain(|module, calls| {
                calls.retain(|call, _| {
                    !before
                        .modules
                        .get(module)
                        .is_some_and(|m| m.contains_key(call))
                });
                !calls.is_empty()
            });
        }
        if self.json {
            println!("{}", serde_json::to_string(&data)?);
        } else if !self.quiet {
            if compare.is_some() {
                println!("New module/syscall pairs");
            }
            print!("{}", self.table(&data, compare.is_some()));
            for alert in data.violations {
                println!("Violation  {}", safe(&alert));
            }
        }
        Ok(())
    }

    fn table(&self, data: &policy::Records, diff: bool) -> String {
        use std::fmt::Write;
        let mut table = format!("{:>8}  {:<32}  MODULE\n", "CALLS", "ACTIVITY");
        for (module, calls) in &data.modules {
            let count: u128 = calls.values().map(|&x| u128::from(x)).sum();
            let labels = calls
                .keys()
                .map(|s| capability(s))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(table, "{count:>8}  {labels:<32}  {}", safe(module));
            if self.verbose || diff {
                let _ = writeln!(
                    table,
                    "          {}",
                    calls
                        .iter()
                        .map(|(s, n)| format!("{s} × {n}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        if data.modules.is_empty() {
            table = "No new syscalls.\n".into();
        }
        table
    }

    #[cfg(target_os = "linux")]
    pub fn finished(
        &self,
        path: &Path,
        (status, signal): (i32, Option<i32>),
        trace: bool,
    ) -> Result<i32> {
        if self.quiet {
            return Ok(status);
        }
        let data = match policy::records(path) {
            Ok(records) => records,
            Err(_) if status != 0 => {
                if self.json {
                    println!("{}", json!({"exit_code":status,"signal":signal,"log":path}));
                }
                return Ok(status);
            }
            Err(err) => return Err(err),
        };
        let count: u128 = data
            .modules
            .values()
            .flat_map(|m| m.values())
            .map(|&n| u128::from(n))
            .sum();
        let modules =
            data.modules.len() - usize::from(data.modules.contains_key("general_requirements"));
        if self.json {
            println!(
                "{}",
                json!({"exit_code":status,"signal":signal,"log":path,"calls":count,"module_count":modules,"modules":data.modules,"violations":data.violations})
            );
        } else {
            if trace {
                eprintln!(
                    "{}  {count} calls  ·  {modules} modules  ·  {}",
                    self.heading("Traced", std::io::stderr().is_terminal()),
                    safe(&path.to_string_lossy())
                );
            } else if signal == Some(libc::SIGSYS) {
                eprintln!(
                    "Process terminated by SIGSYS (exit {status}). Check the seccomp allowlist."
                );
            } else {
                eprintln!(
                    "Exit {status}  ·  {} module violations  ·  {}",
                    data.violations.len(),
                    safe(&path.to_string_lossy())
                );
            }
            if self.verbose
                || (trace && data.modules.len() <= 10 && std::io::stderr().is_terminal())
            {
                eprint!("{}", self.table(&data, false));
            }
            if trace && status == 0 {
                if path == Path::new("trace.log") {
                    eprintln!("Next: secimport build");
                } else {
                    eprintln!("Use secimport build --trace-file with the saved log.");
                }
            }
        }
        Ok(status)
    }
}
