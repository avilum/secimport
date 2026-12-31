"""Render policies for callers that export standalone DTrace or bpftrace scripts."""

import atexit
import re
import sys
import tempfile
from functools import lru_cache
from pathlib import Path
from sys import executable as PYTHON_EXECUTABLE
from typing import List

from secimport.backends.common.instrumentation_backend import InstrumentationBackend
from secimport.backends.common.system_calls import DEFAULT_ALLOWED_SYSCALLS, SYSCALLS_NAMES

SECIMPORT_ROOT = Path(__file__).resolve().parents[2]
PROFILES_DIR_NAME = SECIMPORT_ROOT / "profiles"
BPFTRACE_TEMPLATES_DIR_NAME = SECIMPORT_ROOT / "backends" / "bpftrace_backend"
DTRACE_TEMPLATES_DIR_NAME = SECIMPORT_ROOT / "backends" / "dtrace_backend"
if sys.platform.startswith("linux"):
    TEMPLATES_DIR_NAME = BPFTRACE_TEMPLATES_DIR_NAME
    DEFAULT_BACKEND = InstrumentationBackend.EBPF
else:
    TEMPLATES_DIR_NAME = DTRACE_TEMPLATES_DIR_NAME
    DEFAULT_BACKEND = InstrumentationBackend.DTRACE


@lru_cache(maxsize=1)
def template_directory():
    directory = tempfile.TemporaryDirectory(prefix="secimport-templates-")
    atexit.register(directory.cleanup)
    return Path(directory.name)


def __getattr__(name):
    # This historical attribute is imported by template consumers. CLI users
    # do not need to create temporary files just to import the Python package.
    if name == "BASE_DIR_NAME":
        return template_directory()
    raise AttributeError(name)


def render_syscalls_filter(
    syscalls_list: List[str],
    allow: bool,
    instrumentation_backend: InstrumentationBackend,
    module_name=None,
):
    if not isinstance(allow, bool):
        raise ValueError("allow must be a boolean")
    names = list(dict.fromkeys(call.strip().lower() for call in syscalls_list))
    if any(not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", name) for name in names):
        raise ValueError("invalid syscall name in policy")
    if instrumentation_backend == InstrumentationBackend.DTRACE:
        if module_name is not None:
            raise ValueError("use a YAML policy for per-module DTrace rules")
        operator, join = ("!=", " && ") if allow else ("==", " || ")
        return join.join(f'probefunc {operator} "{name}"' for name in names)
    if instrumentation_backend != InstrumentationBackend.EBPF:
        raise ValueError(f"unsupported backend {instrumentation_backend}")
    key = f'"{module_name}"' if module_name is not None else '@globals["current_module"]'
    return "".join(
        f"@syscalls_filters[{key}, {SYSCALLS_NAMES[name]}] = {1 if allow else 2};  // {name}\n"
        for name in names
        if name in SYSCALLS_NAMES
    )


def build_module_sandbox_from_yaml_template(template_path: Path, backend=DEFAULT_BACKEND):
    """Export the selected legacy script from a trusted module policy."""
    import yaml

    payload = yaml.safe_load(Path(template_path).read_text())
    if not isinstance(payload, dict) or not isinstance(payload.get("modules"), dict):
        raise ValueError("expected a modules mapping")
    modules = payload["modules"]
    if not modules:
        return None
    filters = []
    probes = []
    if backend == InstrumentationBackend.EBPF:
        from secimport.backends.bpftrace_backend.bpftrace_backend import (
            render_bpftrace_probe_for_module,
        )

        template = BPFTRACE_TEMPLATES_DIR_NAME / "default.yaml.template.bt"
        filters.append(
            render_syscalls_filter(DEFAULT_ALLOWED_SYSCALLS, False, backend, "general_requirements")
        )
    elif backend == InstrumentationBackend.DTRACE:
        from secimport.backends.dtrace_backend.dtrace_backend import render_dtrace_probe_for_module

        template = DTRACE_TEMPLATES_DIR_NAME / "default.yaml.template.d"
    else:
        raise ValueError(f"unsupported backend {backend}")
    for name, config in modules.items():
        if (
            not isinstance(name, str)
            or not name
            or any(c in name for c in ('"', "\\", "\n", "\r", "\x00", "*/"))
        ):
            raise ValueError(f"unsupported module name for script export: {name!r}")
        if not isinstance(config, dict) or not isinstance(config.get("destructive"), bool):
            raise ValueError(f"expected boolean destructive flag for {name!r}")
        calls = config.get("syscall_allowlist")
        if not isinstance(calls, list) or not calls or not all(isinstance(c, str) for c in calls):
            raise ValueError(f"expected a nonempty list of syscall names for {name!r}")
        if backend == InstrumentationBackend.EBPF:
            filters.append(render_syscalls_filter(calls, True, backend, name))
            probes.append(render_bpftrace_probe_for_module(name, config["destructive"]))
        else:
            probes.append(render_dtrace_probe_for_module(name, config["destructive"], calls))
    return (
        template.read_text()
        .replace("###SYSCALL_FILTER###", "".join(filters))
        .replace("###INTERPRETER_PATH###", PYTHON_EXECUTABLE)
        .replace("###SUPERVISED_MODULES_PROBES###", "\n\n".join(probes))
    )
