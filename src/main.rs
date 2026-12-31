mod policy;
#[cfg(target_os = "linux")]
mod supervisor;

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(version, about = "Trace CPython system calls by module")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Record a script or an interactive interpreter.
    #[command(alias = "shell")]
    Trace(Trace),
    /// Trace a running CPython process with static USDT probes.
    #[command(alias = "trace_pid")]
    TracePid {
        pid: u32,
        #[arg(
            short = 'o',
            long,
            alias = "trace_log_file",
            default_value = "trace.log"
        )]
        trace_log_file: PathBuf,
    },
    /// Compile trace records into a reviewable syscall policy.
    Build(Build),
    /// Supervise a script or running process under a policy.
    Run(Run),
    /// Train and replay an interactive Python session.
    Interactive,
}

fn default_python() -> PathBuf {
    std::env::var_os("SECIMPORT_PYTHON")
        .unwrap_or_else(|| "python3".into())
        .into()
}

#[derive(Args)]
struct Target {
    #[arg(long)]
    entrypoint: Option<PathBuf>,
    #[arg(long, alias = "python_interpreter", default_value_os_t = default_python())]
    python_interpreter: PathBuf,
}

#[derive(Args)]
struct Trace {
    #[command(flatten)]
    target: Target,
    #[arg(
        short = 'o',
        long,
        alias = "trace_log_file",
        default_value = "trace.log"
    )]
    trace_log_file: PathBuf,
}

#[derive(Args)]
struct Build {
    #[arg(long, alias = "trace_file", default_value = "trace.log")]
    trace_file: PathBuf,
    #[arg(long, alias = "output_yaml_file", default_value = "policy.yaml")]
    output_yaml_file: PathBuf,
    #[arg(long, alias = "output_json_file", default_value = "policy.json")]
    output_json_file: PathBuf,
    #[arg(long, alias = "output_syscalls_file", default_value = "syscalls.txt")]
    output_syscalls_file: PathBuf,
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value = "false")]
    destructive: bool,
    #[arg(long = "no-destructive", hide = true, overrides_with = "destructive")]
    _no_destructive: bool,
}

#[derive(Args)]
struct Run {
    #[command(flatten)]
    target: Target,
    #[arg(long, conflicts_with_all = ["entrypoint", "seccomp"])]
    pid: Option<u32>,
    #[arg(long, aliases = ["sandbox-executable", "sandbox_executable"], default_value = "policy.yaml")]
    policy: PathBuf,
    #[arg(long, alias = "sandbox_logfile", default_value = "sandbox.log")]
    sandbox_logfile: PathBuf,
    #[arg(long, alias = "stop_on_violation", num_args = 0..=1,
          default_missing_value = "true", default_value = "false")]
    stop_on_violation: bool,
    #[arg(
        long = "no-stop-on-violation",
        hide = true,
        overrides_with = "stop_on_violation"
    )]
    _no_stop: bool,
    #[arg(long, alias = "kill_on_violation", num_args = 0..=1,
          default_missing_value = "true", default_value = "false")]
    kill_on_violation: bool,
    #[arg(
        long = "no-kill-on-violation",
        hide = true,
        overrides_with = "kill_on_violation"
    )]
    _no_kill: bool,
    /// Install the union of the policy's syscalls as a kernel seccomp allowlist.
    #[arg(long)]
    seccomp: bool,
}

fn dispatch(command: Commands) -> Result<i32> {
    if let Commands::Build(build) = command {
        policy::build(build)?;
        return Ok(0);
    }
    #[cfg(target_os = "linux")]
    {
        supervisor::dispatch(command)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("tracing requires a Linux kernel; use the Docker image on macOS".into())
    }
}

fn main() {
    let code = dispatch(Cli::parse().command).unwrap_or_else(|err| {
        eprintln!("secimport: {err}");
        1
    });
    std::process::exit(code)
}
