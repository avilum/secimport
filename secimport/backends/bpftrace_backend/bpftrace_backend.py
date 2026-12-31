"""
Import python modules with bpftrace supervision.
Copyright (c) 2022 Avi Lumelsky
"""

import importlib
import os
from sys import executable as PYTHON_EXECUTABLE
from pathlib import Path

from secimport.backends.common.utils import (
    BASE_DIR_NAME,
    SECIMPORT_ROOT,
)

TEMPLATES_DIR_NAME = SECIMPORT_ROOT / "backends" / "bpftrace_backend"


def create_bpftrace_script_for_module(
    module_name: str,
    allow_shells: bool,
    allow_networking: bool,
    log_python_calls: bool,
    log_syscalls: bool,
    log_network: bool,
    log_file_system: bool,
    destructive: bool,
    templates_dir: Path = TEMPLATES_DIR_NAME,
) -> Path:
    module = importlib.machinery.PathFinder().find_spec(module_name)
    if module is None:
        raise ModuleNotFoundError(module_name)
    module_traced_name = module.origin  # e.g this.py
    script_template = ""
    syscalls_filter = ""

    script_template = render_bpftrace_template(
        module_traced_name=module_traced_name,
        allow_shells=allow_shells,
        allow_networking=allow_networking,
        log_python_calls=log_python_calls,
        log_syscalls=log_syscalls,
        log_network=log_network,
        log_file_system=log_file_system,
        destructive=destructive,
        templates_dir=templates_dir,
        interpreter_path=PYTHON_EXECUTABLE,
    )

    script_template = script_template.replace("###SYSCALL_FILTER###", syscalls_filter)

    module_file_name = os.path.join(BASE_DIR_NAME, f"bpftrace_sandbox_{module_name}.bt")
    with open(module_file_name, "w") as module_file:
        module_file.write(script_template)

    os.chmod(module_file_name, 0o644)

    return module_file_name


def run_bpftrace_script_for_module(
    module_name: str,
    allow_shells: bool,
    allow_networking: bool,
    log_python_calls: bool,
    log_syscalls: bool,
    log_network: bool,
    log_file_system: bool,
    destructive: bool,
    use_sudo: bool = False,
    templates_dir: Path = TEMPLATES_DIR_NAME,
    dry_run: bool = True,
):
    if dry_run:
        create_bpftrace_script_for_module(
            module_name,
            allow_shells,
            allow_networking,
            log_python_calls,
            log_syscalls,
            log_network,
            log_file_system,
            destructive,
            templates_dir,
        )
        return True
    from secimport.backends.ebpf.native import supervise_import

    return supervise_import(
        module_name,
        allow_shells,
        allow_networking,
        log_python_calls,
        log_syscalls,
        log_network,
        log_file_system,
        destructive,
        use_sudo,
    )


def render_bpftrace_template(
    module_traced_name: str,
    allow_shells: bool,
    allow_networking: bool,
    log_python_calls: bool,
    log_syscalls: bool,
    log_network: bool,
    log_file_system: bool,
    destructive: bool,
    templates_dir: Path = TEMPLATES_DIR_NAME,
    default_template_filename: str = "default.template.bt",
    interpreter_path: str = PYTHON_EXECUTABLE,
):
    script_template = (templates_dir / default_template_filename).read_text()

    # Updating the right binary to be probed by bpftrace
    script_template = script_template.replace("###INTERPRETER_PATH###", interpreter_path)

    # PYTHON instrumentations
    code_syscall_entry = ""
    if log_python_calls is True:
        code_function_entry = (templates_dir / "actions/log_python_module_entry.bt").read_text()
        code_function_exit = (templates_dir / "actions/log_python_module_exit.bt").read_text()
        script_template = script_template.replace("###FUNCTION_ENTRY###", code_function_entry)
        script_template = script_template.replace("###FUNCTION_EXIT###", code_function_exit)
    else:
        script_template = script_template.replace("###FUNCTION_ENTRY###", "")
        script_template = script_template.replace("###FUNCTION_EXIT###", "")

    # SYSCALLS instrumentations
    if log_syscalls is True:
        _code = (templates_dir / "actions/log_syscall.bt").read_text()
        code_syscall_entry += f"{_code};\n"

    if log_file_system is True:
        filter_fs_code = (templates_dir / "filters/file_system.bt").read_text()
        code_syscall_entry += f"{filter_fs_code}\n{{"
        action_log_file_system = (templates_dir / "actions/log_file_system.bt").read_text()
        code_syscall_entry += f"{action_log_file_system}}}\n"

    if allow_networking is False or log_network is True:
        filter_networking_code = (templates_dir / "filters/networking.bt").read_text()
        code_syscall_entry += f"{filter_networking_code}{{\n"

        if log_network is True:
            action_log_network = (templates_dir / "actions/log_network.bt").read_text()
            code_syscall_entry += f"{action_log_network}\n"

        if allow_networking is False:
            action_kill = (templates_dir / "actions/kill_process.bt").read_text()
            code_syscall_entry += f"{action_kill}\n"
        code_syscall_entry += "}\n"

    if allow_shells is False:
        filter_processes_code = (templates_dir / "filters/processes.bt").read_text()
        code_syscall_entry += f"{filter_processes_code}{{\n"
        action_kill_on_processing = (templates_dir / "actions/kill_on_processing.bt").read_text()
        code_syscall_entry += f"{action_kill_on_processing}}}\n"

    script_template = script_template.replace("###SYSCALL_ENTRY###", code_syscall_entry)
    script_template = script_template.replace("###MODULE_NAME###", module_traced_name)

    # Updating the destructive behavior
    script_template = script_template.replace("###DESTRUCTIVE###", "1" if destructive else "0")
    from secimport.backends.common.syscall_table import render_bpftrace_source

    return render_bpftrace_source(script_template)


def render_bpftrace_probe_for_module(
    module_name: str,
    destructive: bool,
    templates_dir: Path = TEMPLATES_DIR_NAME,
    interpreter_path: str = PYTHON_EXECUTABLE,
) -> str:
    # Loading the probe allowlist template
    probe_template = (templates_dir / "probes/module_syscalls_allowlist_template.bt").read_text()

    # Adding a probe filter for the specified python module
    supervision_filter = (
        templates_dir / "filters/is_current_module_under_supervision.bt"
    ).read_text()

    # Adding the action according to the 'destructive' flag:  kill if destructive, log otherwise
    supervision_action = ""
    if destructive is True:
        action_kill_process = (templates_dir / "actions/kill_process.bt").read_text()
        supervision_action = f"{{{action_kill_process}}}\n"
    else:
        action_log_syscall = (templates_dir / "actions/log_syscall.bt").read_text()
        supervision_action = f"{{{action_log_syscall}}}\n"

    # Updating the template with the filters, their actions, and module name
    probe_template = probe_template.replace("###SUPERVISED_MODULES_FILTER###", supervision_filter)
    probe_template = probe_template.replace("###SUPERVISED_MODULES_ACTION###", supervision_action)
    probe_template = probe_template.replace("###MODULE_NAME###", module_name)

    # Updating the destructive behavior
    probe_template = probe_template.replace("###DESTRUCTIVE###", "1" if destructive else "0")

    probe_template = probe_template.replace("###INTERPRETER_PATH###", interpreter_path)
    return probe_template
