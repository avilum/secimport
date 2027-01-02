"""Run from the benchmark image with a native Linux secimport executable."""
import argparse
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from benchmark import measure  # noqa: E402


def run(script, cli, repeats):
    print(script.name, flush=True)
    commands = {
        "python": [sys.executable, "-IB", script],
        "seccomp": [cli, "run", "--entrypoint", script, "--seccomp"],
    }
    expected = subprocess.check_output(commands["python"]).split()[0]

    alerts = []

    def check(name, stdout):
        value, ns = stdout.split()
        if value != expected:
            raise RuntimeError(f"{name} returned a different result")
        if name != "python":
            log = Path("trace.log" if name == "trace" else "sandbox.log")
            data = log.read_text()
            write = f"@modules_syscalls[{script}, write]:"
            if not data.endswith("# secimport complete\n") or write not in data:
                raise RuntimeError("incomplete or unattributed trace")
            if name != "trace":
                alerts.append(data.count("[SECURITY PROFILE VIOLATED]"))
                log.unlink()
        return int(ns) / 1e6

    check("trace", subprocess.check_output([cli, "trace", "--entrypoint", script]))
    subprocess.run([cli, "build"], check=True)
    measure(commands, check, repeats)
    print(f"Module alerts per replay (warm-up first): {alerts}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--case", choices=["mobilenet", "web", "sqlite_lookup"])
    args = parser.parse_args()
    cli = args.binary.resolve(strict=True)
    if args.repeats < 1:
        parser.error("repeats must be positive")
    os.environ["SECIMPORT_PYTHON"] = sys.executable
    print(platform.machine(), platform.release(), platform.python_version(), flush=True)
    for case in [args.case] if args.case else ["mobilenet", "web", "sqlite_lookup"]:
        with tempfile.TemporaryDirectory() as directory:
            os.chdir(directory)
            run(HERE / (case + ".py"), cli, args.repeats)
            os.chdir(HERE)
