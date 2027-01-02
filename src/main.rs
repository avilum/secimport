#[cfg(target_os = "linux")]
mod demo;
mod output;
mod policy;
#[cfg(target_os = "linux")]
mod supervisor;

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(version, about = "Trace CPython system calls by module")]
struct Cli {
    #[command(flatten)]
    output: output::Output,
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
    /// Show syscall counts per module, optionally comparing two logs.
    Report {
        #[arg(default_value = "trace.log")]
        log: PathBuf,
        /// Show only module/syscall pairs absent from the earlier log.
        #[arg(long)]
        compare: Option<PathBuf>,
    },
    /// Test the Python interpreter, eBPF attachment and seccomp replay.
    Doctor,
    /// Run an isolated local example in a temporary directory.
    Demo {
        #[arg(value_enum, default_value = "dependency")]
        example: Example,
    },
    /// Train and replay an interactive Python session.
    Interactive,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Example {
    Dependency,
    Agent,
    Update,
}

fn default_python() -> PathBuf {
    std::env::var_os("SECIMPORT_PYTHON")
        .unwrap_or_else(|| "python3".into())
        .into()
}

#[derive(Args)]
struct Target {
    #[arg(value_name = "SCRIPT", conflicts_with = "entrypoint")]
    script: Option<PathBuf>,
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
    #[arg(long, conflicts_with_all = ["entrypoint", "script", "seccomp"])]
    pid: Option<u32>,
    #[arg(long, aliases = ["sandbox-executable", "sandbox_executable"], default_value = "policy.yaml")]
    policy: PathBuf,
    #[arg(long, alias = "sandbox_logfile", default_value = "sandbox.log")]
    sandbox_logfile: PathBuf,
    #[arg(long, alias = "stop_on_violation", require_equals=true, num_args = 0..=1,
          default_missing_value = "true", default_value = "false")]
    stop_on_violation: bool,
    #[arg(
        long = "no-stop-on-violation",
        hide = true,
        overrides_with = "stop_on_violation"
    )]
    _no_stop: bool,
    #[arg(long, alias = "kill_on_violation", require_equals=true, num_args = 0..=1,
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

fn dispatch(cli: Cli) -> Result<i32> {
    let out = cli.output;
    let command = match cli.command {
        Commands::Build(build) => {
            let path = build.output_yaml_file.clone();
            let summary = policy::build(build)?;
            out.built(&path, &summary);
            return Ok(0);
        }
        Commands::Report { log, compare } => {
            out.report(&log, compare.as_deref())?;
            return Ok(0);
        }
        command => command,
    };
    #[cfg(target_os = "linux")]
    {
        supervisor::dispatch(command, &out)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = command;
        Err("tracing requires a Linux kernel; use the Docker image on macOS".into())
    }
}

// Keep the original "--kill-on-violation false" spelling while allowing
// "--kill-on-violation app.py" without treating the filename as a boolean.
fn arguments(args: impl IntoIterator<Item = std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    let mut args = args.into_iter().peekable();
    let mut result = Vec::new();
    while let Some(mut arg) = args.next() {
        if arg == "--" {
            result.push(arg);
            result.extend(args);
            break;
        }
        if matches!(
            arg.to_str(),
            Some(
                "--kill-on-violation"
                    | "--stop-on-violation"
                    | "--kill_on_violation"
                    | "--stop_on_violation"
            )
        ) && args.peek().is_some_and(|a| a == "true" || a == "false")
        {
            arg.push("=");
            arg.push(args.next().unwrap());
        }
        result.push(arg);
    }
    result
}

fn main() {
    let cli = Cli::parse_from(arguments(std::env::args_os()));
    let json = cli.output.json;
    let code = dispatch(cli).unwrap_or_else(|err| {
        if json {
            println!("{}", serde_json::json!({"error":err.to_string()}));
        } else {
            eprintln!("secimport: {err}");
        }
        1
    });
    std::process::exit(code)
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn positional_and_named_entrypoints_are_exclusive() {
        for command in ["trace", "run"] {
            assert!(Cli::try_parse_from(["secimport", command, "app.py"]).is_ok());
            assert!(Cli::try_parse_from(["secimport", command, "--entrypoint", "app.py"]).is_ok());
            assert!(Cli::try_parse_from([
                "secimport",
                command,
                "--entrypoint",
                "app.py",
                "other.py"
            ])
            .is_err());
        }
        assert!(Cli::try_parse_from(["secimport", "run", "--pid", "42", "app.py"]).is_err());
    }

    #[test]
    fn action_flags_work_before_scripts_and_with_legacy_booleans() {
        for (args, expected) in [
            (vec!["--kill-on-violation", "app.py"], true),
            (vec!["--kill_on_violation", "false", "app.py"], false),
        ] {
            let args = arguments(["secimport", "run"].into_iter().chain(args).map(Into::into));
            let Commands::Run(run) = Cli::try_parse_from(args).unwrap().command else {
                panic!()
            };
            assert_eq!(run.kill_on_violation, expected);
            assert_eq!(run.target.script.unwrap(), PathBuf::from("app.py"));
        }
    }
}
