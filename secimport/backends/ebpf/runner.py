"""Trusted CPython bootstrap for the Rust supervisor. Descriptor 3 is private."""

import ctypes
import functools
import importlib.machinery
import os
import site
import sys
import threading
import types


class FilterProgram(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.c_void_p)]


def load_filter(path):
    # Keep the bootstrap's allocation pattern consistent across training
    # and replay. Even creating a ctypes type per policy length can shift
    # an arena allocation into a different module during site initialization.
    buf = ctypes.create_string_buffer(4096 * 8)
    size = 0
    if path:
        with open(path, "rb") as source:
            size = source.readinto(buf)
            if not size or size % 8 or source.read(1):
                raise ValueError("invalid seccomp instruction stream")
    program = FilterProgram(size // 8, ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    syscall = libc.syscall
    seccomp = {"aarch64": 277, "x86_64": 317}[os.uname().machine]

    def install():
        # SECCOMP_SET_MODE_FILTER with TSYNC applies to existing threads too.
        # Keep the instructions alive until the kernel has copied the program.
        if not buf or syscall(seccomp, 1, 1, ctypes.byref(program)) != 0:
            raise OSError(ctypes.get_errno(), "synchronizing seccomp policy")

    return install


def profiler(path, log_calls=False):
    library = ctypes.CDLL(path)
    entry = library.secimport_function_entry
    leave = library.secimport_function_return
    for probe in (entry, leave):
        probe.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int)
        probe.restype = None

    def profile(frame, event, arg):
        if event == "call" or event == "return":
            if log_calls:
                print(event, frame.f_code.co_filename, frame.f_code.co_name, file=sys.stderr)
            probe = entry if event == "call" else leave
            probe(
                os.fsencode(frame.f_code.co_filename),
                os.fsencode(frame.f_code.co_name),
                frame.f_lineno or 0,
            )

    return profile


def install_profile(shim, log_calls=False):
    hook = profiler(shim, log_calls)
    threading.setprofile(hook)
    sys.setprofile(hook)


def prepare_context(path):
    """Keep the active filename available to the syscall probe on each thread."""
    library = ctypes.PyDLL(path)
    get_slot = library.secimport_slot
    get_slot.argtypes = ()
    get_slot.restype = ctypes.POINTER(ctypes.c_char * 256)
    register = library.secimport_context
    register.argtypes = (ctypes.c_void_p,)
    register.restype = None

    class Context(threading.local):
        def __init__(self):
            self.state = [], get_slot().contents

    context = Context()

    @functools.lru_cache(maxsize=4096)
    def filename(name):
        data = os.fsencode(name)
        if not data or len(data) >= 255 or b"\0" in data:
            raise ValueError(f"Invalid module filename: {name!r}")
        return data

    def enter(code, offset, exc=None):
        frames, slot = context.state
        name = filename(code.co_filename)
        if not frames:
            slot.value = name
            register(slot)
        elif frames[-1] is not name:
            slot.value = name
        frames.append(name)

    def leave(code, offset, result):
        frames, slot = context.state
        if not frames:  # The bootstrap itself started before monitoring.
            return
        name = frames.pop()
        if not frames:
            register(None)
        elif frames[-1] is not name:
            slot.value = frames[-1]

    if hasattr(sys, "monitoring"):
        monitor = sys.monitoring
        tool = next(i for i in (3, 4, 5, 2, 1, 0) if monitor.get_tool(i) is None)
        monitor.use_tool_id(tool, "secimport")
        events = monitor.events
        for event in (events.PY_START, events.PY_RESUME, events.PY_THROW):
            monitor.register_callback(tool, event, enter)
        for event in (events.PY_RETURN, events.PY_YIELD, events.PY_UNWIND):
            monitor.register_callback(tool, event, leave)
        mask = (
            events.PY_START | events.PY_RESUME | events.PY_THROW
            | events.PY_RETURN | events.PY_YIELD | events.PY_UNWIND
        )
        return functools.partial(monitor.set_events, tool, mask)

    def profile(frame, event, arg):
        if event == "call":
            enter(frame.f_code, 0)
        elif event == "return":
            leave(None, 0, arg)

    def activate():
        threading.setprofile(profile)
        sys.setprofile(profile)

    return activate


def drop_capabilities():
    # The supervisor keeps its tracing privileges. The application never
    # needs them, even when the container starts the supervisor as root.
    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Caps(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint32) for name in ("effective", "permitted", "inheritable")]

    libc = ctypes.CDLL(None, use_errno=True)
    capset = {"aarch64": 91, "x86_64": 126}[os.uname().machine]
    if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(
        capset, ctypes.byref(Header(0x20080522, 0)), (Caps * 2)()
    ):
        raise OSError(ctypes.get_errno(), "dropping tracing privileges")


def main():
    shim, filter_path, script = sys.argv[1:]
    install = load_filter(filter_path)
    # Load the shared object before the supervisor attaches its uprobe.
    activate = prepare_context(shim)
    drop_capabilities()
    target = types.ModuleType("__main__")
    if script:
        path = os.path.abspath(script)
        with open(path, "rb") as stream:
            source = stream.read()
        target.__file__ = path
        target.__loader__ = importlib.machinery.SourceFileLoader("__main__", path)
    os.write(3, b"P")
    if os.read(3, 1) != b"G":
        raise SystemExit("supervisor exited before attach")
    os.close(3)
    if filter_path:
        install()
    activate()
    sys.modules["__main__"] = target
    sys.argv = [script]
    site.main()
    sys.path.insert(0, os.path.dirname(path) if script else "")
    if script:
        exec(compile(source, path, "exec"), target.__dict__)
    else:
        import code

        code.interact(local=target.__dict__)


if __name__ == "__main__":
    main()
