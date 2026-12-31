"""
Import python modules with syscalls supervision.

Copyright (c) 2022 Avi Lumelsky
"""

from secimport.backends.common.instrumentation_backend import InstrumentationBackend
from secimport.backends.common.utils import DEFAULT_BACKEND


def secure_import(
    module_name: str,
    allow_shells: bool = False,
    allow_networking: bool = False,
    use_sudo: bool = False,
    log_python_calls: bool = False,  # When True, the log file might reach GB in seconds.
    log_syscalls: bool = False,
    log_network: bool = False,
    log_file_system: bool = False,
    destructive: bool = True,
    backend=DEFAULT_BACKEND,
    **kwargs,
):
    """Import a module after attaching its process and networking restrictions."""
    if backend == InstrumentationBackend.EBPF:
        from secimport.backends.ebpf.native import supervise_import as supervise
    elif backend == InstrumentationBackend.DTRACE:
        from secimport.backends.dtrace_backend.dtrace_backend import (
            run_dtrace_script_for_module as supervise,
        )
    else:
        raise NotImplementedError(f"backend '{backend}' is not implemented.")

    if not supervise(
        module_name=module_name,
        allow_shells=allow_shells,
        allow_networking=allow_networking,
        use_sudo=use_sudo,
        log_python_calls=log_python_calls,
        log_syscalls=log_syscalls,
        log_network=log_network,
        log_file_system=log_file_system,
        destructive=destructive,
    ):
        raise RuntimeError(f"Could not start supervision for {module_name}")
    return __import__(module_name, **kwargs)
