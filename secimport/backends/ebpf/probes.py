"""Resolve probe sites for the in-process Python API."""

import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path
from typing import Optional

from secimport.backends.common.syscall_table import linux_syscall_arch

_NATIVE = Path(__file__).resolve().parent


class DynamicUSDTError(RuntimeError):
    pass


def has_static_usdt(python_executable: Optional[str] = None) -> bool:
    if not sys.platform.startswith("linux"):
        return True
    exe = python_executable or sys.executable
    if os.path.realpath(shutil.which(exe) or exe) == os.path.realpath(sys.executable):
        return str(sysconfig.get_config_var("WITH_DTRACE")) == "1"
    return (
        subprocess.check_output(
            [exe, "-c", 'import sysconfig; print(sysconfig.get_config_var("WITH_DTRACE"))'],
            text=True,
        ).strip()
        == "1"
    )


def usdt_attach_path(python_executable: Optional[str] = None) -> str:
    exe = python_executable or sys.executable
    if has_static_usdt(exe):
        return os.path.realpath(shutil.which(exe) or exe)
    shim = _NATIVE / "bin" / linux_syscall_arch() / "libsecimport_sdt.so"
    if not shim.is_file():
        raise DynamicUSDTError(f"Missing {shim}. Run {_NATIVE / 'build.sh'} on Linux.")
    return str(shim)


def _prepare_tracing_filesystem():
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return
    tracing = Path("/sys/kernel/tracing")
    if tracing.is_dir() and not (tracing / "events").exists():
        subprocess.run(["mount", "-t", "tracefs", "tracefs", str(tracing)], check=True)
