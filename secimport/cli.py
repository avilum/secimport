"""Python entry point and compatibility methods for the native secimport CLI."""

import argparse
import os
import platform
import subprocess
import sys
from pathlib import Path


def _executable():
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Tracing requires Linux. Use the Docker image on macOS.")
    arch = platform.machine()
    binary = Path(__file__).parent / "backends" / "ebpf" / "bin" / arch / "secimport"
    if not binary.is_file():
        raise RuntimeError(f"No packaged secimport binary for {arch}. See docs/INSTALL.md.")
    return str(binary)


def _call(*args):
    result = subprocess.run(
        [_executable(), *map(str, args)],
        env={
            **os.environ,
            "SECIMPORT_PYTHON": sys.executable,
        },
    )
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


class SecImportCLI:
    """Callable equivalents of the command-line operations."""

    @staticmethod
    def trace(entrypoint=None, python_interpreter=sys.executable, trace_log_file="trace.log"):
        args = ["trace", "--python-interpreter", python_interpreter, "-o", trace_log_file]
        if entrypoint is not None:
            args.extend(["--entrypoint", entrypoint])
        return _call(*args)

    shell = trace

    @staticmethod
    def trace_pid(pid, trace_log_file="trace.log"):
        if pid <= 0:
            raise ValueError("pid must be positive")
        return _call("trace-pid", pid, "-o", trace_log_file)

    @staticmethod
    def build(
        trace_file="trace.log",
        output_json_file="policy.json",
        output_yaml_file="policy.yaml",
        output_syscalls_file="syscalls.txt",
        destructive=False,
    ):
        if not sys.platform.startswith("linux"):
            from secimport._portable_build import build

            return build(
                trace_file, output_json_file, output_yaml_file, output_syscalls_file, destructive
            )
        args = [
            "build",
            "--trace-file",
            trace_file,
            "--output-json-file",
            output_json_file,
            "--output-yaml-file",
            output_yaml_file,
            "--output-syscalls-file",
            output_syscalls_file,
        ]
        if destructive:
            args.append("--destructive")
        if _call(*args):
            raise ValueError(f"Could not build policy from {trace_file}")
        return output_yaml_file

    @staticmethod
    def run(
        entrypoint=None,
        sandbox_executable=None,
        python_interpreter=sys.executable,
        pid=None,
        stop_on_violation=False,
        kill_on_violation=False,
        sandbox_logfile=None,
        seccomp=False,
    ):
        if stop_on_violation and kill_on_violation:
            raise ValueError("Choose one violation action")
        if pid is not None and (pid <= 0 or entrypoint is not None or seccomp):
            raise ValueError(
                "PID attachment requires a positive PID without an entrypoint or seccomp"
            )
        args = ["run", "--python-interpreter", python_interpreter]
        for option, value in (
            ("--entrypoint", entrypoint),
            ("--pid", pid),
            ("--policy", sandbox_executable),
            ("--sandbox-logfile", sandbox_logfile),
        ):
            if value is not None:
                args.extend([option, value])
        for flag, active in (
            ("--stop-on-violation", stop_on_violation),
            ("--kill-on-violation", kill_on_violation),
            ("--seccomp", seccomp),
        ):
            if active:
                args.append(flag)
        return _call(*args)

    @staticmethod
    def interactive():
        return _call("interactive")

    @staticmethod
    def compile_sandbox_from_profile(
        template_filename="policy.yaml", sandbox_filename_prefix="sandbox"
    ):
        """Export standalone scripts for consumers of the legacy template API."""
        from secimport import InstrumentationBackend, build_module_sandbox_from_yaml_template

        for ext, backend in (
            ("d", InstrumentationBackend.DTRACE),
            ("bt", InstrumentationBackend.EBPF),
        ):
            script = build_module_sandbox_from_yaml_template(
                template_path=Path(template_filename), backend=backend
            )
            if not script:
                raise ValueError(f"No modules in {template_filename}")
            destination = Path(f"{sandbox_filename_prefix}.{ext}")
            destination.write_text(script)
            destination.chmod(destination.stat().st_mode | 0o100)
        return str(destination)


def main(argv=None):
    if sys.platform.startswith("linux"):
        if argv is not None:
            return _call(*argv)
        binary = _executable()
        os.execve(
            binary, [binary, *sys.argv[1:]], {**os.environ, "SECIMPORT_PYTHON": sys.executable}
        )

    parser = argparse.ArgumentParser(
        prog="secimport", description="Build policies offline. Live tracing requires Linux."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build")
    for name, default in (
        ("trace_file", "trace.log"),
        ("output_yaml_file", "policy.yaml"),
        ("output_json_file", "policy.json"),
        ("output_syscalls_file", "syscalls.txt"),
    ):
        build.add_argument("--" + name.replace("_", "-"), "--" + name, dest=name, default=default)
    build.add_argument("--destructive", action="store_true")
    options = vars(parser.parse_args(argv))
    options.pop("command")
    try:
        SecImportCLI.build(**options)
    except (ValueError, OSError) as error:
        parser.exit(1, f"secimport: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
