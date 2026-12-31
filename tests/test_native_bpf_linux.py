"""Privileged Linux checks for the native loader.

These attach a real eBPF program. They do nothing on macOS or as an
unprivileged user.
"""

import os
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path

from secimport.cli import SecImportCLI
from secimport.backends.common.syscall_table import active_syscall_maps


def _can_load_bpf():
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return False
    return os.environ.get("SECIMPORT_TEST_BPF") == "1"


@unittest.skipUnless(_can_load_bpf(), "set SECIMPORT_TEST_BPF=1 on a BPF-enabled Linux host")
class TestNativeBPFOnLinux(unittest.TestCase):
    def test_cli_round_trip_and_target_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "entry point.py"
            script.write_text("import os\nos.write(1, b'hello')\nos._exit(7)\n")
            cli = [sys.executable, "-m", "secimport.cli"]
            for args, status in [
                (["trace", "--entrypoint", str(script)], 7),
                (["build"], 0),
                (["run", "--entrypoint", str(script), "--kill-on-violation"], 7),
            ]:
                with self.subTest(args=args):
                    result = subprocess.run(cli + args, cwd=directory, capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, status, result.stderr)
            self.assertNotIn("SECURITY PROFILE VIOLATED", (Path(directory) / "sandbox.log").read_text())

    def test_secure_import_supervises_nested_calls_in_optimized_python(self):
        with tempfile.TemporaryDirectory() as directory:
            module = Path(directory) / "worker.py"
            module.write_text("import socket\ndef work(): socket.socket().close()\n")
            result = subprocess.run(
                [sys.executable, "-O", "-c",
                 "import secimport; module = secimport.secure_import('worker'); module.work()"],
                cwd=directory, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, -9, result.stderr)
            self.assertIn("SECURITY PROFILE VIOLATED", result.stderr)

    def test_trace_records_write_under_the_full_module_path(self):
        directory = tempfile.mkdtemp(prefix="secimport-site-packages-")
        module = Path(directory) / "fairly_long_distribution" / "internal"
        module.mkdir(parents=True)
        script = module / "implementation.py"
        script.write_text(
            "import os\n"
            "def target_function():\n"
            "    os.write(1, b'hello-from-target\\n')\n"
            "target_function()\n"
        )
        log = Path(directory) / "trace.log"
        SecImportCLI.trace(str(script), trace_log_file=str(log))
        text = log.read_text()
        self.assertIn(f"@modules_syscalls[{script}, write]:", text)
        self.assertNotIn(f"@modules_syscalls[{script}, semget]:", text)
        self.assertGreater(len(str(script)), 64)

    def test_nested_calls_and_new_threads_restore_the_calling_module(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "helper.py").write_text("import os\ndef work(): os.getpid()\n")
            script = folder / "target.py"
            script.write_text(
                "import helper, os, threading\n"
                "def work():\n"
                "    helper.work()\n"
                "    os.getppid()\n"
                "thread = threading.Thread(target=work)\n"
                "thread.start()\nthread.join()\n"
            )
            log = folder / "trace.log"
            self.assertEqual(SecImportCLI.trace(str(script), trace_log_file=str(log)), 0)
            self.assertIn(f"@modules_syscalls[{folder / 'helper.py'}, getpid]:", log.read_text())
            self.assertIn(f"@modules_syscalls[{script}, getppid]:", log.read_text())

    def test_empty_allowlist_kills_the_process(self):
        directory = tempfile.mkdtemp(prefix="secimport-kill-")
        script = Path(directory) / "target_mod.py"
        script.write_text(
            "import os\n"
            "def target_function():\n"
            "    os.write(1, b'hello-from-target\\n')\n"
            "target_function()\n"
        )
        policy = Path(directory) / "policy.yaml"
        policy.write_text("modules: {}\n")
        log = Path(directory) / "sandbox.log"
        code = SecImportCLI.run(str(script), str(policy), kill_on_violation=True, sandbox_logfile=str(log))
        self.assertEqual(code, 137)
        self.assertIn("SECURITY PROFILE VIOLATED", log.read_text())
        self.assertNotIn("semget", log.read_text())

    def test_allowing_every_syscall_lets_the_process_finish(self):
        directory = tempfile.mkdtemp(prefix="secimport-allow-")
        script = Path(directory) / "target_mod.py"
        script.write_text(
            "import os\n"
            "def target_function():\n"
            "    os.write(1, b'hello-from-target\\n')\n"
            "target_function()\n"
        )
        names = sorted(active_syscall_maps()[1])
        policy = Path(directory) / "policy.yaml"
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is not installed")
        policy.write_text(
            yaml.dump(
                {
                    "modules": {
                        "general_requirements": {
                            "destructive": True,
                            "syscall_allowlist": names,
                        }
                    }
                }
            )
        )
        log = Path(directory) / "sandbox.log"
        code = SecImportCLI.run(str(script), str(policy), kill_on_violation=True, sandbox_logfile=str(log))
        self.assertEqual(code, 0)
        self.assertNotIn("SECURITY PROFILE VIOLATED", log.read_text())
        self.assertIn(f"@modules_syscalls[{script}, write]:", log.read_text())


if __name__ == "__main__":
    unittest.main()
