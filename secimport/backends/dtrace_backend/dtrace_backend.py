"""
Import python modules with dtrace supervision.

Copyright (c) 2022 Avi Lumelsky
"""

import importlib
import importlib.machinery  # important for importlib to work for our use case
import os
import subprocess
import time
from pathlib import Path
from typing import List


from secimport.backends.common.instrumentation_backend import InstrumentationBackend
from secimport.backends.common.utils import (
    BASE_DIR_NAME,
    SECIMPORT_ROOT,
    render_syscalls_filter,
)

TEMPLATES_DIR_NAME = SECIMPORT_ROOT / "backends" / "dtrace_backend"
DEFAULT_BACKEND = InstrumentationBackend.DTRACE
PROFILES_DIR_NAME = SECIMPORT_ROOT / "profiles"


def run_dtrace_script_for_module(
    module_name: str,
    allow_shells: bool,
    allow_networking: bool,
    use_sudo: bool,
    log_python_calls: bool,
    log_syscalls: bool,
    log_network: bool,
    log_file_system: bool,
    destructive: bool,
    templates_dir: Path = TEMPLATES_DIR_NAME,
):
    module_file_path = create_dtrace_script_for_module(
        module_name=module_name,
        allow_shells=allow_shells,
        allow_networking=allow_networking,
        log_python_calls=log_python_calls,
        log_syscalls=log_syscalls,
        log_network=log_network,
        log_file_system=log_file_system,
        destructive=destructive,
        templates_dir=templates_dir,
    )
    output_file = BASE_DIR_NAME / f"dtrace_sandbox_{module_name}.log"
    command = [
        "dtrace",
        "-q",
        "-s",
        module_file_path,
        "-p",
        str(os.getpid()),
        "-o",
        str(output_file),
    ]
    if use_sudo:
        command.insert(0, "sudo")
    supervisor = subprocess.Popen(command)
    time.sleep(5)
    if supervisor.poll() is not None:
        raise RuntimeError(f"DTrace exited during attachment with status {supervisor.returncode}")
    return True


def create_dtrace_script_for_module(
    module_name: str,
    allow_shells: bool,
    allow_networking: bool,
    log_python_calls: bool,
    log_syscalls: bool,
    log_network: bool,
    log_file_system: bool,
    destructive: bool,
    templates_dir: Path = TEMPLATES_DIR_NAME,
) -> str:
    module = importlib.machinery.PathFinder().find_spec(module_name)
    if module is None:
        raise ModuleNotFoundError(module_name)
    module_traced_name = module.origin  # e.g this.py

    script_template = render_dscript_template(
        module_traced_name=module_traced_name,
        allow_shells=allow_shells,
        allow_networking=allow_networking,
        log_python_calls=log_python_calls,
        log_syscalls=log_syscalls,
        log_network=log_network,
        log_file_system=log_file_system,
        destructive=destructive,
        templates_dir=templates_dir,
    )

    module_file_name = os.path.join(BASE_DIR_NAME, f"dtrace_sandbox_{module_name}.d")
    with open(module_file_name, "w") as module_file:
        module_file.write(script_template)

    subprocess.run(["dtrace", "-s", module_file_name, "-e"], check=True)
    return module_file_name


def render_dscript_template(
    module_traced_name: str,
    allow_shells: bool,
    allow_networking: bool,
    log_python_calls: bool,
    log_syscalls: bool,
    log_network: bool,
    log_file_system: bool,
    destructive: bool,
    templates_dir: Path = TEMPLATES_DIR_NAME,
    default_template_filename: str = "default.template.d",
):
    script_template = (templates_dir / default_template_filename).read_text()

    if destructive is True:
        destructive = (templates_dir / "headers/destructive.d").read_text()
        script_template = script_template.replace("###DESTRUCTIVE###", destructive)
    else:
        script_template = script_template.replace("###DESTRUCTIVE###", "")

    # PYTHON instrumentations
    code_syscall_entry = ""
    if log_python_calls is True:
        code_function_entry = (templates_dir / "actions/log_python_module_entry.d").read_text()
        code_function_exit = (templates_dir / "actions/log_python_module_exit.d").read_text()
        script_template = script_template.replace("###FUNCTION_ENTRY###", code_function_entry)
        script_template = script_template.replace("###FUNCTION_EXIT###", code_function_exit)
    else:
        script_template = script_template.replace("###FUNCTION_ENTRY###", "")
        script_template = script_template.replace("###FUNCTION_EXIT###", "")

    # SYSCALLS instrumentations
    if log_syscalls is True:
        _code = (templates_dir / "actions/log_syscall.d").read_text()
        code_syscall_entry += f"{_code};\n"

    if log_file_system is True:
        filter_fs_code = (templates_dir / "filters/file_system.d").read_text()
        code_syscall_entry += f"{filter_fs_code}\n{{"
        action_log_file_system = (templates_dir / "actions/log_file_system.d").read_text()
        code_syscall_entry += f"{action_log_file_system}}}\n"

    if allow_networking is False or log_network is True:
        filter_networking_code = (templates_dir / "filters/networking.d").read_text()
        code_syscall_entry += f"{filter_networking_code}{{\n"

        if log_network is True:
            action_log_network = (templates_dir / "actions/log_network.d").read_text()
            code_syscall_entry += f"{action_log_network}\n"

        if allow_networking is False:
            action_kill = (templates_dir / "actions/kill_process.d").read_text()
            code_syscall_entry += f"{action_kill}\n"
        code_syscall_entry += "}\n"

    if allow_shells is False:
        filter_processes_code = (templates_dir / "filters/processes.d").read_text()
        code_syscall_entry += f"{filter_processes_code}{{\n"
        action_kill_on_processing = (templates_dir / "actions/kill_on_processing.d").read_text()
        code_syscall_entry += f"{action_kill_on_processing}}}\n"

    script_template = script_template.replace("###SYSCALL_ENTRY###", code_syscall_entry)
    script_template = script_template.replace("###MODULE_NAME###", module_traced_name)
    return script_template


def render_dtrace_probe_for_module(
    module_name: str,
    destructive: bool,
    syscalls_allowlist: List[str],
    templates_dir: Path = TEMPLATES_DIR_NAME,
) -> str:
    # Loading the probe allowlist template
    probe_template = (templates_dir / "probes/module_syscalls_allowlist_template.d").read_text()

    # Adding a syscalls filter
    syscalls_filter = render_syscalls_filter(
        syscalls_list=syscalls_allowlist,
        allow=True,
        instrumentation_backend=InstrumentationBackend.DTRACE,
    )
    probe_template = probe_template.replace("###SYSCALL_FILTER###", syscalls_filter)

    # Adding a probe filter for the specified python module
    supervision_filter = (
        templates_dir / "filters/is_current_module_under_supervision.d"
    ).read_text()

    # Adding the action according to the 'destructive' flag:  kill if destructive, log otherwise
    supervision_action = ""
    if destructive is True:
        action_kill_process = (templates_dir / "actions/kill_process.d").read_text()
        supervision_action = f"{{{action_kill_process}}}\n"
    else:
        action_log_syscall = (templates_dir / "actions/log_syscall.d").read_text()
        supervision_action = f"{{{action_log_syscall}}}\n"

    # Updating the template
    probe_template = probe_template.replace("###SUPERVISED_MODULES_FILTER###", supervision_filter)
    probe_template = probe_template.replace("###SUPERVISED_MODULES_ACTION###", supervision_action)
    probe_template = probe_template.replace("###MODULE_NAME###", module_name)
    return probe_template
