// Exercise the installed CLI with temporary fixtures. Never touch a user's
// trace or policy and never execute third-party code from the working directory.
use crate::{output::Output, policy, Example, Result};
use serde_json::json;
use std::{fs, io::IsTerminal, process::Command};

pub fn run(example: Option<Example>, out: &Output) -> Result<i32> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let exe = std::env::current_exe()?;
    let step = |args: &[&str], expected: i32| -> Result<()> {
        let result = Command::new(&exe)
            .current_dir(root)
            .arg("--quiet")
            .args(args)
            .output()?;
        if result.status.code() != Some(expected) {
            return Err(format!(
                "{} returned {} (expected {expected})\n{}Check SECIMPORT_PYTHON, tracefs, BPF and perf permissions. See docs/INSTALL.md.",
                args.join(" "), result.status, String::from_utf8_lossy(&result.stderr)
            ).into());
        }
        Ok(())
    };
    let (title, name, baseline, changed, syscall) = match example {
        None => ("doctor", "check", "import os\nos.getpid()", "", ""),
        Some(Example::Dependency) => (
            "Suspicious dependency",
            "sample_package",
            "import _socket",
            "_socket.socket().close()",
            "socket",
        ),
        Some(Example::Agent) => (
            "Agent shell request",
            "agent",
            "import os",
            "os.execv('/bin/sh', ['sh', '-c', 'exit 0'])",
            "execve",
        ),
        Some(Example::Update) => (
            "Dependency update 1.2 → 1.3",
            "example_package",
            "import os",
            "os.listdir('.')",
            "getdents64",
        ),
    };
    let package = root.join(name);
    fs::create_dir(&package)?;
    let module = package.join("__init__.py");
    fs::write(root.join("app.py"), format!("import {name}\n"))?;
    fs::write(&module, format!("{baseline}\n"))?;
    let say = |msg: &str| {
        if !out.quiet && !out.json {
            println!("{msg}");
        }
    };
    say(&out.heading(title, std::io::stdout().is_terminal()));
    step(&["trace", "app.py"], 0)?;
    step(&["build"], 0)?;
    step(&["run", "app.py", "--seccomp"], 0)?;
    if example.is_none() {
        let data = policy::records(&root.join("sandbox.log"))?;
        if !data
            .modules
            .get(module.to_str().ok_or("invalid path")?)
            .is_some_and(|m| m.contains_key("getpid"))
        {
            return Err("probe did not attribute getpid to the test module".into());
        }
        if out.json {
            println!(
                "{}",
                json!({"python":crate::default_python(),"ebpf":true,"seccomp":true})
            );
        }
        say("PASS  Python started, eBPF attributed getpid, seccomp replay succeeded.");
        return Ok(0);
    }
    say("  Trained on app.py and replayed the original policy successfully.");
    fs::write(&module, format!("{baseline}\n{changed}\n"))?;
    if out.verbose {
        say(&format!("  Added  {changed}"));
    }
    step(&["run", "app.py"], 0)?;
    let data = policy::records(&root.join("sandbox.log"))?;
    let relative = format!("{name}/__init__.py");
    if !data
        .violations
        .iter()
        .any(|s| s.contains(&format!("{relative} called syscall {syscall} ")))
    {
        return Err(format!("missing {syscall} violation for {relative}").into());
    }
    say(&format!("  Audit     {relative}  + {syscall}"));
    let update = matches!(example, Some(Example::Update));
    if update {
        let before = policy::records(&root.join("trace.log"))?;
        let path = module.to_str().ok_or("invalid module path")?;
        let added: Vec<_> = data
            .modules
            .get(path)
            .ok_or("missing updated module")?
            .keys()
            .filter(|call| {
                !before
                    .modules
                    .get(path)
                    .is_some_and(|m| m.contains_key(*call))
            })
            .cloned()
            .collect();
        say(&format!(
            "  1.2 → 1.3  Newly observed: {}",
            added.join(", ")
        ));
        if out.json {
            println!(
                "{}",
                json!({"demo":title,"module":relative,"new_syscall":syscall,"added":added})
            );
        }
        return Ok(0);
    }
    step(&["run", "app.py", "--seccomp"], 159)?;
    say("  Seccomp   Process terminated by SIGSYS (exit 159)");
    if out.json {
        println!(
            "{}",
            json!({"demo":title,"module":relative,"new_syscall":syscall,"seccomp_exit":159})
        );
    }
    Ok(0)
}
