import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml
from secimport.cli import SecImportCLI, main


class TestSecImportCLI(unittest.TestCase):
    def test_cli_help_and_invalid_options(self):
        for args, expected in [(["--help"], 0), (["trace-pid"], 2), (["run", "--unknown"], 2)]:
            with self.subTest(args=args):
                result = subprocess.run(
                    [sys.executable, "-m", "secimport.cli", *args], capture_output=True
                )
                self.assertEqual(result.returncode, expected)

    def test_linux_build_with_punctuation_and_duplicate_records(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            self.addCleanup(os.chdir, previous)
            trace = Path("trace input.log")
            trace.write_text(
                "header\n@modules_syscalls[, read]: 4\n"
                "@modules_syscalls[/example, app.py, write]: 7\n"
                "@modules_syscalls[/example, app.py, write]: 2\n"
            )
            self.assertEqual(main(["build", "--trace-file", str(trace)]), 0)
            modules = yaml.safe_load(Path("policy.yaml").read_text())["modules"]
            self.assertEqual(modules["/example, app.py"]["syscall_allowlist"], ["write"])
            self.assertEqual(
                json.loads(Path("policy.json").read_text())["general_requirements"], ["read"]
            )
            self.assertEqual(Path("syscalls.txt").read_text(), "read, write")
            self.assertFalse(Path("sandbox.log").exists())
            self.assertFalse(Path("sandbox.bt").exists())
            trace.write_text("no samples\n")
            with self.assertRaises(ValueError):
                SecImportCLI.build(str(trace))

    def test_incomplete_native_trace_cannot_replace_a_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "trace.log"
            trace.write_text("# secimport trace v1\n@modules_syscalls[, write]: 1\n")
            with self.assertRaises(ValueError):
                SecImportCLI.build(str(trace))

    def test_heap_requirement_is_specific_to_launched_python(self):
        from secimport._portable_build import build

        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            self.addCleanup(os.chdir, previous)
            for marker in ("", "# runtime: cpython\n"):
                Path("trace.log").write_text(
                    f"# secimport trace v1\n{marker}@modules_syscalls[app.py, write]: 1\n"
                    "# secimport complete\n"
                )
                for builder in (build, SecImportCLI.build):
                    builder("trace.log", "policy.json", "policy.yaml", "syscalls.txt", False)
                    policy = yaml.safe_load(Path("policy.yaml").read_text())["modules"]
                    self.assertEqual("general_requirements" in policy, bool(marker))
                    self.assertEqual(Path("syscalls.txt").read_text(), "brk, write" if marker else "write")

    def test_cli_propagates_target_exit_and_signal(self):
        for code, expected in [(7, 7), (-9, 137)]:
            with self.subTest(code=code), patch("sys.platform", "linux"), patch(
                "secimport.cli._executable", return_value="secimport"
            ), patch("subprocess.run", return_value=subprocess.CompletedProcess([], code)):
                self.assertEqual(main(["run", "--entrypoint", "test.py"]), expected)
