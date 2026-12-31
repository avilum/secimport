"""Linux v6.18 native syscall ABIs, from arch/x86/entry/syscalls/syscall_64.tbl
and scripts/syscall.tbl (arm64 common, 64, renameat, rlimit and memfd_secret).
The tables are bundled so production hosts need no kernel development headers.
"""

import json
import platform
import sys
from pathlib import Path

_TABLE_DIR = Path(__file__).resolve().parent / "syscalls"


def linux_syscall_arch() -> str:
    """Architecture key for the Linux syscall ABI, or x86_64 off Linux."""
    if not sys.platform.startswith("linux"):
        return "x86_64"
    machine = platform.machine().lower()
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    return machine


def active_syscall_maps(arch: str = None):
    """Return (number -> name, name -> number) for arch or the current machine."""
    arch = arch or linux_syscall_arch()
    if arch not in ("aarch64", "x86_64"):
        raise ValueError(f"Unsupported Linux syscall ABI: {arch}")
    table = json.loads((_TABLE_DIR / f"{arch}.json").read_text())
    numbers = {int(number): name for number, name in table.items()}
    return numbers, {name: number for number, name in numbers.items()}


def bpftrace_syscall_block(arch: str = None) -> str:
    """bpftrace statements that fill @sysname and @sysnum for this machine."""
    by_number, by_name = active_syscall_maps(arch)
    lines = ['printf("REGISTERING SYSCALLS...\\n");']
    for number in sorted(by_number):
        lines.append(f'    @sysname[{number}] = "{by_number[number]}";')
    lines.append("")
    for name in sorted(by_name):
        lines.append(f'    @sysnum["{name}"] = {by_name[name]};')
    return "\n".join(lines)


def render_bpftrace_source(source: str, arch: str = None) -> str:
    if "###SYSCALL_TABLE###" not in source:
        return source
    return source.replace("###SYSCALL_TABLE###", bpftrace_syscall_block(arch))


def rendered_trace_script() -> Path:
    """Write profiles/trace.bt with this machine's syscall numbers filled in."""
    from secimport.backends.common.utils import BASE_DIR_NAME, PROFILES_DIR_NAME

    rendered = render_bpftrace_source((PROFILES_DIR_NAME / "trace.bt").read_text())
    BASE_DIR_NAME.mkdir(parents=True, exist_ok=True)
    destination = BASE_DIR_NAME / "trace.bt"
    destination.write_text(rendered)
    destination.chmod(0o755)
    return destination
