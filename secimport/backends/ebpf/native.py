"""Construct the native Linux loader command and its policy tables."""

import atexit
import os
import re
import select
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import List, Optional

import yaml

from secimport.backends.common.syscall_table import active_syscall_maps, linux_syscall_arch

_EBPF_DIR = Path(__file__).resolve().parent


class NativeBPFError(RuntimeError):
    pass


def _artifact(relative):
    path = _EBPF_DIR / relative
    if not path.is_file():
        raise NativeBPFError(
            f"Missing {path}. Build the native backend with {_EBPF_DIR / 'build.sh'} on Linux."
        )
    return path


def bpf_object_path() -> Path:
    return _artifact(f"secimport.{linux_syscall_arch()}.bpf.o")


def loader_path() -> Path:
    return _artifact(Path("bin") / linux_syscall_arch() / "secimport-loader")


def find_policy(sandbox_executable: str) -> Path:
    path = Path(sandbox_executable)
    if path.suffix == ".bt":
        path = path.with_name("policy.yaml")
    if not path.is_file():
        raise FileNotFoundError(f"No policy at {path}. Run 'secimport build' or specify --policy.")
    return path


def resolve_usdt_path(pid: int, attach_path: str) -> str:
    if pid <= 0:
        raise ValueError("pid must be positive")
    proc = Path("/proc") / str(pid)
    # A shared CPython build keeps its probes in libpython. Resolve the
    # target's own mount namespace for attach-by-PID.
    if os.path.realpath(attach_path) == os.path.realpath(proc / "exe"):
        for line in (proc / "maps").read_text().splitlines():
            fields = line.split(maxsplit=5)
            if len(fields) != 6 or "x" not in fields[1]:
                continue
            name = Path(fields[5]).name
            if re.fullmatch(r"libpython\d+\.\d+[a-z]*\.so(?:\.\d+)*", name):
                return str(proc / "root" / fields[5].lstrip("/"))
        return str(proc / "exe")
    return attach_path


@lru_cache(maxsize=1)
def _workdir():
    directory = tempfile.TemporaryDirectory(prefix="secimport-")
    atexit.register(directory.cleanup)
    return Path(directory.name)


@lru_cache(maxsize=4)
def write_names_file(arch: str = None) -> Path:
    by_number, _ = active_syscall_maps(arch)
    with tempfile.NamedTemporaryFile(mode="w", dir=_workdir(), delete=False) as names:
        for number, name in sorted(by_number.items()):
            names.write(f"{number} {name}\n")
    return Path(names.name)


def write_allow_file(policy_path: str, arch: str = None) -> Path:
    payload = yaml.safe_load(Path(policy_path).read_text())
    if not isinstance(payload, dict) or not isinstance(payload.get("modules"), dict):
        raise ValueError(f"{policy_path}: expected a modules mapping")
    _, by_name = active_syscall_maps(arch)
    lines = []
    for module, config in payload["modules"].items():
        if (
            not isinstance(module, str)
            or not module
            or len(os.fsencode(module)) >= 255
            or any(ch in module for ch in "\r\n\t\x00")
        ):
            raise ValueError(f"Invalid module name in {policy_path}: {module!r}")
        allow = config.get("syscall_allowlist") if isinstance(config, dict) else None
        if not isinstance(allow, list):
            raise ValueError(f"{module}: expected a syscall_allowlist list")
        for name in allow:
            normalized = name.strip() if isinstance(name, str) else ""
            number = by_name.get(normalized)
            if number is None:
                raise ValueError(f"Unknown syscall {name!r} for {arch or linux_syscall_arch()}")
            lines.append(f"{number}\t{module}\n")
    with tempfile.NamedTemporaryFile(mode="w", dir=_workdir(), delete=False) as allow_file:
        allow_file.writelines(lines)
    return Path(allow_file.name)


def loader_command(
    pid: int,
    attach_path: str,
    mode: str,
    output: str,
    policy: Optional[str] = None,
    action: str = "none",
) -> List[str]:
    from secimport.backends.ebpf.probes import _prepare_tracing_filesystem

    if not sys.platform.startswith("linux"):
        raise NativeBPFError("The native eBPF loader runs on Linux.")
    if linux_syscall_arch() not in ("aarch64", "x86_64"):
        raise NativeBPFError(f"Unsupported Linux architecture: {linux_syscall_arch()}")
    _prepare_tracing_filesystem()
    command = [
        str(loader_path()),
        "--object",
        str(bpf_object_path()),
        "--pid",
        str(pid),
        "--usdt",
        resolve_usdt_path(pid, attach_path),
        "--mode",
        mode,
        "--action",
        action,
        "--names",
        str(write_names_file()),
        "--output",
        output,
    ]
    if Path(attach_path).name == "libsecimport_sdt.so":
        command.append("--shim")
    if policy:
        command.extend(["--allow", str(write_allow_file(policy))])
    return command


def trace_callback(output):
    return lambda pid, path: loader_command(pid, path, "trace", output)


def sandbox_callback(output, policy, action):
    return lambda pid, path: loader_command(pid, path, "sandbox", output, policy, action)


def supervise_import(
    module_name,
    allow_shells,
    allow_networking,
    log_python_calls,
    log_syscalls,
    log_network,
    log_file_system,
    destructive,
    use_sudo=False,
):
    """Attach the module-specific restrictions before importing the target."""
    import importlib.util
    from secimport.backends.ebpf.runner import install_profile

    spec = importlib.util.find_spec(module_name)
    if spec is None or not spec.origin:
        raise ModuleNotFoundError(module_name)
    denied = set()
    if not allow_shells:
        denied.update(("clone", "clone3", "fork", "vfork", "execve", "execveat"))
    if not allow_networking:
        denied.add("socket")
    _, names = active_syscall_maps()
    with tempfile.NamedTemporaryFile(mode="w", dir=_workdir(), delete=False) as policy:
        yaml.safe_dump(
            {"modules": {spec.origin: {"syscall_allowlist": sorted(denied & names.keys())}}}, policy
        )
    # WITH_DTRACE can be set even when the installed executable lacks usable
    # function probes. We control this interpreter, so use the same shim as run.
    probe = str(_EBPF_DIR / "bin" / linux_syscall_arch() / "libsecimport_sdt.so")
    install_profile(probe, log_python_calls)
    output = Path(f"secimport-{os.getpid()}-{module_name}.log")
    argv = loader_command(
        os.getpid(), probe, "denylist", str(output), policy.name, "kill" if destructive else "none"
    )
    if use_sudo and os.geteuid() != 0:
        argv.insert(0, "sudo")
    watch = []
    if log_syscalls:
        watch.append("all")
    if log_network:
        watch.append("network")
    if log_file_system:
        watch.append("files")
    if watch:
        argv.extend(["--log", ",".join(watch)])
    loader = subprocess.Popen(argv, stdout=subprocess.PIPE)
    try:
        if (
            not select.select([loader.stdout], [], [], 60)[0]
            or loader.stdout.readline() != b"ATTACHED\n"
        ):
            raise NativeBPFError("The native module supervisor failed to attach.")
    except BaseException:
        loader.kill()
        loader.wait()
        raise
    finally:
        loader.stdout.close()
    # The loader detects target exit and writes its summary independently.
    return True
