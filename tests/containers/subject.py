"""Benign syscall witnesses. All filesystem changes are inside a private tmpfs."""

import os
import sys


def main():
    case = os.environ["SECIMPORT_CASE"]
    print("entered", case, flush=True)
    if case == "baseline":
        os.write(1, b"baseline write\n")
    elif case == "heap-query":
        import ctypes

        # Query the current program break without changing it.
        number = {"x86_64": 12, "aarch64": 214}[os.uname().machine]
        ctypes.CDLL(None).syscall(number, ctypes.c_void_p())
    elif case == "wait":
        import time

        with open("workload-ready", "w") as marker:
            marker.write(str(os.getpid()))
        time.sleep(45)
    elif case == "privileges":
        with open("/proc/self/status") as status:
            fields = dict(line.split(":", 1) for line in status if ":" in line)
        for field in ("CapEff", "CapPrm", "CapInh", "CapAmb"):
            assert int(fields[field].strip(), 16) == 0
        assert int(fields["NoNewPrivs"]) == 1
    elif case == "thread-socket":
        import socket
        import threading

        thread = threading.Thread(target=lambda: socket.socket().close())
        thread.start()
        thread.join()
    elif case == "without-hook":
        import socket

        sys.setprofile(None)
        if hasattr(sys, "monitoring"):
            monitor = sys.monitoring
            for tool in range(6):
                if monitor.get_tool(tool) == "secimport":
                    monitor.set_events(tool, 0)
        socket.socket().close()
    elif case == "exec":
        os.execv("/bin/true", ["true"])
    elif case == "spawn":
        import subprocess

        subprocess.run(["/bin/true"], check=True)
    elif case == "fork":
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
    elif case == "socket":
        import socket

        socket.socket().close()
    elif case == "socketpair":
        import socket

        for sock in socket.socketpair():
            sock.close()
    elif case == "unlink":
        os.unlink("witness")
    elif case == "rename":
        os.rename("witness", "renamed")
    elif case == "chmod":
        os.chmod("witness", 0o777)
    elif case == "truncate":
        os.truncate("witness", 0)
    elif case == "child-exec":
        child = os.fork()
        if child == 0:
            os.execv("/bin/true", ["true"])
        _, status = os.waitpid(child, 0)
        import signal

        if os.waitstatus_to_exitcode(status) != -signal.SIGSYS:
            raise RuntimeError("child did not inherit the filter")
    else:
        raise ValueError(case)
    print("finished", case, flush=True)


if __name__ == "__main__":
    main()
