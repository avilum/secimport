"""Compare installed policy builders or measure a Linux CLI against plain CPython."""

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def measure(commands, check, repeats):
    samples = {name: [] for name in commands}
    order = list(commands)
    for trial in range(repeats + 1):
        for name in order:
            start = time.perf_counter_ns()
            result = subprocess.run(commands[name], stdout=subprocess.PIPE, check=True, timeout=60)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            inner = check(name, result.stdout)
            if trial:  # Discard the first round, including one warm-up per command.
                samples[name].append((elapsed, inner))
        order = order[1:] + order[:1]

    for name, pairs in samples.items():
        for label, values in zip(("total", "loop"), zip(*pairs)):
            if values[0] is not None:
                print(
                    f"{name:12} {label:5} {statistics.median(values):8.2f} ms "
                    f"(range {min(values):.2f}–{max(values):.2f})",
                    flush=True,
                )


def build(before, after, native, repeats):
    import yaml

    calls = "read write close openat fstat lseek mmap munmap getpid gettid".split()
    modules = [f"/app/mod{i}.py" for i in range(100)]
    Path("trace.log").write_text(
        "".join(f"@modules_syscalls[{m}, {s}]: 1\n" for m in modules for s in calls)
    )
    expected = {module: sorted(calls) for module in modules}

    def check(name, stdout):
        summary = json.loads(Path("policy.json").read_text())
        policy = yaml.safe_load(Path("policy.yaml").read_text())["modules"]
        for mapping in (summary, {k: v["syscall_allowlist"] for k, v in policy.items()}):
            actual = {k: sorted(s.strip() for s in v) for k, v in mapping.items()}
            if actual != expected:
                raise RuntimeError(f"{name} generated an unexpected policy")
        Path("policy.json").unlink()
        Path("policy.yaml").unlink()

    commands = {
        "before": [before, "build"],
        "after": [after, "build"],
        "standalone": [native, "build"],
    }
    measure(commands, check, repeats)


def runtime(native, repeats):
    os.environ["SECIMPORT_PYTHON"] = sys.executable
    script = Path("app.py").resolve()
    plain = [sys.executable, "-B", script]
    trace = [native, "trace", "--entrypoint", script]
    audit = [native, "run", "--entrypoint", script]
    commands = {"python": plain, "trace": trace, "audit": audit, "seccomp": audit + ["--seccomp"]}

    def check(name, stdout):
        answer, _, duration = stdout.rstrip().partition(b" ")
        if answer != expected:
            raise RuntimeError(f"{name} produced unexpected output: {stdout!r}")
        if name != "python":
            path = Path("trace.log" if name == "trace" else "sandbox.log")
            log = path.read_text()
            if (
                not log.endswith("# secimport complete\n")
                or f"@modules_syscalls[{script}, write]: 1\n" not in log
                or "SECURITY PROFILE VIOLATED" in log
            ):
                raise RuntimeError(log)
            path.unlink()
        return int(duration) / 1e6 if duration else None

    for label, expected, source in (
        ("One write", b"hello", "import os\nos.write(1, b'hello\\n')\n"),
        ("100,000 JSON records", b"4200000", """import json, os, time
record = '{"value":42}'
start = time.perf_counter_ns()
total = sum(json.loads(record)["value"] for _ in range(100_000))
elapsed = time.perf_counter_ns() - start
os.write(1, f"{total} {elapsed}\\n".encode())
"""),
    ):
        print(label, flush=True)
        script.write_text(source)
        training = subprocess.check_output(trace)
        subprocess.run([native, "build"], check=True)
        check("trace", training)
        measure(commands, check, repeats)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path, help="standalone Linux executable")
    parser.add_argument(
        "--build", nargs=2, type=Path, metavar=("BEFORE", "AFTER"),
        help="compare two installed entry points instead of tracing",
    )
    parser.add_argument("--repeats", type=int, default=15)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    native = args.native.resolve(strict=True)
    installed = [p.resolve(strict=True) for p in args.build or []]
    print(platform.machine(), platform.release(), platform.python_version(), flush=True)
    with tempfile.TemporaryDirectory() as workdir:
        os.chdir(workdir)
        if installed:
            build(*installed, native, args.repeats)
        else:
            runtime(native, args.repeats)
