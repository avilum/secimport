"""Exercise the installed executable on the container's actual interpreter."""

import json
import os
import platform
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = HERE / "subject.py"
CLI = "/opt/secimport"


def execute(case, args, expected=0):
    proc = subprocess.run(
        [CLI, *args],
        env={**os.environ, "SECIMPORT_CASE": case},
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != expected:
        raise RuntimeError(
            f"{args} [{case}] returned {proc.returncode}, expected {expected}\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    return proc.stdout


def policy(names):
    Path("checked.yaml").write_text(
        json.dumps({"modules": {"general_requirements": {"syscall_allowlist": sorted(names)}}})
    )


def verify_tracer_exit():
    marker = Path("workload-ready")
    with subprocess.Popen(
        [CLI, "trace", "--entrypoint", str(APP)],
        env={**os.environ, "SECIMPORT_CASE": "wait"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as command:
        try:
            deadline = time.monotonic() + 10
            while not marker.exists() or not marker.read_text():
                if command.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("target did not report ready")
                time.sleep(0.02)
            target = int(marker.read_text())
            children = Path(f"/proc/{command.pid}/task/{command.pid}/children")
            (loader,) = set(map(int, children.read_text().split())) - {target}
            os.kill(loader, signal.SIGTERM)
            _, diagnostic = command.communicate(timeout=5)
            assert command.returncode != 0 and "tracer exited" in diagnostic, diagnostic
            assert not Path(f"/proc/{target}").exists()
        finally:
            if command.poll() is None:
                command.kill()


def verify_attribution():
    # A suspended generator must give the caller its module back, even on
    # exception unwinding. Run on two different threads in the same process.
    helper = Path("helper.py").resolve()
    helper.write_text(
        "import os\n"
        "def values():\n"
        "    yield os.getpid()\n"
        "    yield os.getpid()\n"
        "    raise ValueError\n"
    )
    app = Path("caller.py").resolve()
    app.write_text(
        "import helper, os, threading\n"
        "def work():\n"
        "    try:\n"
        "        for value in helper.values():\n"
        "            os.getppid()\n"
        "    except ValueError:\n"
        "        os.getppid()\n"
        "worker = threading.Thread(target=work)\n"
        "worker.start()\n"
        "work()\n"
        "worker.join()\n"
    )
    execute("context", ["trace", "--entrypoint", str(app)])
    records = Path("trace.log").read_text().splitlines()
    assert f"@modules_syscalls[{helper}, getpid]: 4" in records, records
    assert f"@modules_syscalls[{app}, getppid]: 6" in records, records


def verify_cli():
    assert json.loads(execute("baseline", ["doctor", "--json"]))["ebpf"]
    for example, call in (("dependency", "socket"), ("agent", "execve"), ("update", "getdents64")):
        result = json.loads(execute("baseline", ["demo", example, "--json"]))
        assert result["new_syscall"] == call
        if example == "update":
            assert call in result["added"]
        else:
            assert result["seccomp_exit"] == 159

    trace = json.loads(execute("baseline", ["trace", str(APP), "--json"]))
    assert trace["modules"][str(APP)]["write"] == 3
    built = json.loads(execute("baseline", ["build", "--json"]))
    assert built["unique_syscalls"] > 0
    replay = json.loads(execute("baseline", ["run", str(APP), "--seccomp", "--json"]))
    assert replay["exit_code"] == 0 and not replay["violations"]
    assert "finished baseline" in execute("baseline", ["run", "--quiet", str(APP)])
    earlier = Path("earlier.log")
    earlier.write_text("@modules_syscalls[a,b.py, read]: 1\n")
    Path("later.log").write_text(
        earlier.read_text() + "@modules_syscalls[a,b.py, socket]: 2\n"
        "@modules_syscalls[a,b.py, socket]: 3\n"
    )
    diff = json.loads(execute("baseline", ["report", "later.log", "--compare", str(earlier), "--json"]))
    assert diff["modules"] == {"a,b.py": {"socket": 5}}
    assert "socket" in execute("baseline", ["report", "later.log", "-v", "--no-color"])
    Path("bad.log").write_text("# secimport trace v1\n" + earlier.read_text())
    execute("baseline", ["report", "bad.log"], 1)


def verify():
    verify_cli()
    names = set(
        json.loads((Path("/opt/syscalls") / f"{platform.machine()}.json").read_text()).values()
    )
    trace = ["trace", "--entrypoint", str(APP)]
    run = ["run", "--entrypoint", str(APP)]
    assert "finished baseline" in execute("baseline", trace)
    recorded = Path("trace.log").read_text()
    assert f"@modules_syscalls[{APP}, write]:" in recorded
    assert recorded.endswith("# secimport complete\n")
    execute("baseline", ["build"])
    generated = json.loads(Path("policy.json").read_text())
    assert "write" in generated[str(APP)]
    assert "brk" in generated["general_requirements"]
    assert "finished baseline" in execute("baseline", run)
    assert f"@modules_syscalls[{APP}, write]:" in Path("sandbox.log").read_text()

    for _ in range(3):
        assert "finished baseline" in execute("baseline", run + ["--seccomp"])
        log = Path("sandbox.log").read_text()
        assert log.endswith("# secimport complete\n") and "SECURITY PROFILE VIOLATED" not in log

    # Positive controls establish that this image and the outer container
    # permit each operation without the inner policy.
    assert "finished privileges" in execute("privileges", run)
    actions = {
        "heap-query": {"brk"},
        "exec": {"execve", "execveat"},
        "spawn": {"clone", "clone3", "vfork", "fork"},
        "fork": {"clone", "clone3", "vfork", "fork"},
        "socket": {"socket"},
        "thread-socket": {"socket"},
        "without-hook": {"socket"},
        "socketpair": {"socketpair"},
        "unlink": {"unlink", "unlinkat"},
        "rename": {"rename", "renameat", "renameat2"},
        "chmod": {"chmod", "fchmod", "fchmodat", "fchmodat2"},
        "truncate": {"truncate", "ftruncate"},
    }
    secured = run + ["--policy", "checked.yaml", "--seccomp"]
    witness = Path("witness")
    for case, forbidden in actions.items():
        witness.write_bytes(b"intact")
        witness.chmod(0o600)
        policy(names)
        output = execute(case, secured)
        assert f"entered {case}" in output
        if case != "exec":
            assert f"finished {case}" in output
        if case == "unlink":
            assert not witness.exists()
        elif case == "rename":
            assert not witness.exists() and Path("renamed").read_bytes() == b"intact"
        elif case == "chmod":
            assert witness.stat().st_mode & 0o777 == 0o400
            witness.chmod(0o600)
        elif case == "truncate":
            assert witness.stat().st_size == 0
        Path("renamed").unlink(missing_ok=True)
        witness.write_bytes(b"intact")
        witness.chmod(0o600)
        policy(names - forbidden)
        output = execute(case, secured, 128 + signal.SIGSYS)
        # CPython itself may call brk during site initialization, before the
        # explicit heap query. The denial must still be SIGSYS in either case.
        if case != "heap-query":
            assert f"entered {case}" in output, (case, output)
        assert f"finished {case}" not in output, (case, output)
        assert witness.read_bytes() == b"intact" and not Path("renamed").exists()
        assert witness.stat().st_mode & 0o777 == 0o600

    policy(names - {"execve", "execveat"})
    assert "finished child-exec" in execute("child-exec", secured)
    policy(set())
    execute("baseline", run + ["--policy", "checked.yaml", "--kill-on-violation"], 137)
    assert "SECURITY PROFILE VIOLATED" in Path("sandbox.log").read_text()
    verify_attribution()
    verify_tracer_exit()
    print(
        json.dumps(
            {
                "tracer_loss": "workload terminated",
                "python": sys.version.split()[0],
                "machine": platform.machine(),
                "kernel": platform.release(),
                "trace_build_run": "passed",
                "seccomp_cases": sorted([*actions, "child-exec"]),
            }
        )
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("test assertions require a non-optimized interpreter")
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        os.chdir(folder)
        verify()
