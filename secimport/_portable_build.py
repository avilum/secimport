"""Offline policy generation for Python installations on non-Linux hosts."""

import json
import os
import re
import shlex
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import yaml


def build(trace_file, output_json_file, output_yaml_file, output_syscalls_file, destructive):
    nsjail_sandbox_file = "nsjail-seccomp-sandbox.sh"
    system_interpreter = sys.executable
    if not Path(trace_file).exists():
        raise FileNotFoundError(trace_file)

    native_trace = False
    launched_python = False
    last_record = ""
    modules = defaultdict(set)
    with open(trace_file, encoding="utf-8") as trace:
        for line_number, line in enumerate(trace, 1):
            line = line.strip()
            if not line:
                continue
            last_record = line
            if line != "# secimport complete" and line.startswith("# secimport "):
                if native_trace or modules:
                    raise ValueError(f"Unexpected trace header in {trace_file}")
                if line != "# secimport trace v1":
                    raise ValueError(f"Expected a native trace log in {trace_file}")
                native_trace = True
            if native_trace and line == "# runtime: cpython" and not modules:
                launched_python = True
            if not line.startswith("@modules_syscalls["):
                continue
            match = re.fullmatch(r"@modules_syscalls\[(.*)\]:\s*\d+", line)
            if not match:
                raise ValueError(f"Malformed syscall record at {trace_file}:{line_number}")
            module, _, syscall = match[1].rpartition(",")
            syscall = syscall.strip()
            if not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", syscall):
                raise ValueError(f"Invalid syscall at {trace_file}:{line_number}")
            if module in ("", "None"):
                module = "general_requirements"
            modules[module].add(syscall)
    if native_trace and last_record != "# secimport complete":
        raise ValueError(f"Incomplete trace in {trace_file}")
    if not modules:
        raise ValueError(f"No syscall records in {trace_file}")
    if launched_python:
        # The allocator may release heap space only on replay or at exit.
        modules["general_requirements"].add("brk")
    modules_and_syscalls = {name: sorted(modules[name]) for name in sorted(modules)}
    syscalls_txt = ", ".join(sorted(set.union(*modules.values())))
    nsjail_sandbox_cmd = (
        f"nsjail -Ml -Mo --chroot / --port 8000 --user 99999 --group 99999 "
        f"--seccomp_string 'ALLOW {{ {syscalls_txt} }} DEFAULT KILL' "
        f"-- {shlex.quote(system_interpreter)} -i"
    )

    policy = {
        "modules": {
            name: {"destructive": destructive, "syscall_allowlist": names}
            for name, names in modules_and_syscalls.items()
        }
    }
    outputs = [
        (Path(output_syscalls_file), syscalls_txt, False),
        (Path(nsjail_sandbox_file), "#!/bin/sh\nexec " + nsjail_sandbox_cmd + "\n", True),
        (Path(output_json_file), json.dumps(modules_and_syscalls, indent=4), False),
        (Path(output_yaml_file), yaml.safe_dump(policy), False),
    ]
    paths = {path.resolve() for path, _, _ in outputs}
    if len(paths) != len(outputs) or Path(trace_file).resolve() in paths:
        raise ValueError("The trace and each build output need distinct paths")
    staged = []
    try:
        for path, content, executable in outputs:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=path.parent, delete=False
            ) as tmp:
                staged.append((Path(tmp.name), path))
                tmp.write(content)
            if executable:
                os.chmod(tmp.name, 0o700)
        for tmp_path, path in staged:
            os.replace(tmp_path, path)
    finally:
        for tmp_path, _ in staged:
            tmp_path.unlink(missing_ok=True)
    return output_yaml_file
