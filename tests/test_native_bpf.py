import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from secimport.backends.ebpf.native import (
    NativeBPFError,
    bpf_object_path,
    find_policy,
    loader_command,
    resolve_usdt_path,
    sandbox_callback,
    trace_callback,
    write_allow_file,
    write_names_file,
)
from secimport.cli import SecImportCLI

try:
    import yaml
except ImportError:
    yaml = None

from secimport.backends.ebpf import native

_EBPF_DIR = Path(native.__file__).resolve().parent
_LONG_MODULE = (
    "/tmp/secimport_site_packages/fairly_long_distribution/internal/implementation.py"
)


def _linux_loader():
    """Make the loader command buildable on a machine that is not Linux."""
    stack = ExitStack()
    stack.enter_context(patch("sys.platform", "linux"))
    stack.enter_context(
        patch(
            "secimport.backends.ebpf.native.loader_path",
            return_value=Path("/opt/secimport-loader"),
        )
    )
    stack.enter_context(
        patch(
            "secimport.backends.ebpf.native.bpf_object_path",
            return_value=Path("/opt/secimport.bpf.o"),
        )
    )
    stack.enter_context(
        patch("secimport.backends.ebpf.probes._prepare_tracing_filesystem")
    )
    return stack


class TestNativeBPF(unittest.TestCase):
    def test_names_file_uses_the_architecture_table(self):
        aarch64 = "\n" + write_names_file(arch="aarch64").read_text()
        x86 = "\n" + write_names_file(arch="x86_64").read_text()
        self.assertIn("\n63 read\n", aarch64)
        self.assertIn("\n64 write\n", aarch64)
        self.assertIn("\n56 openat\n", aarch64)
        self.assertIn("\n0 read\n", x86)
        self.assertIn("\n1 write\n", x86)
        self.assertNotIn("\n64 write\n", x86)
        self.assertNotIn("bpftrace", aarch64)

    def test_shipped_objects_are_elf_files_for_both_architectures(self):
        for name in ("secimport.aarch64.bpf.o", "secimport.x86_64.bpf.o"):
            path = _EBPF_DIR / name
            self.assertTrue(path.is_file(), name)
            self.assertEqual(path.read_bytes()[:4], b"\x7fELF")
            self.assertGreater(path.stat().st_size, 1000)

    def test_module_names_fit_a_site_packages_path(self):
        header = (_EBPF_DIR / "maps.h").read_text()
        self.assertIn("#define SECIMPORT_MODULE_LEN 256", header)
        self.assertLess(len(_LONG_MODULE), 256)
        self.assertGreater(len(_LONG_MODULE), 64)

    def test_resolve_usdt_path_keeps_a_real_library_path(self):
        self.assertEqual(
            resolve_usdt_path(os.getpid(), "/tmp/.secimport/libsecimport_sdt.so"),
            "/tmp/.secimport/libsecimport_sdt.so",
        )

    def test_loader_command_refuses_to_run_off_linux(self):
        if sys.platform.startswith("linux"):
            self.skipTest("this assertion is for a non-Linux host")
        with self.assertRaises(NativeBPFError):
            loader_command(1, "/tmp/lib.so", "trace", "/tmp/trace.log")

    def test_find_policy_accepts_the_yaml_next_to_a_sandbox_name(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            policy = folder / "policy.yaml"
            policy.write_text("modules: {}\n")
            self.assertEqual(find_policy(str(folder / "sandbox.bt")), policy)

    def test_find_policy_accepts_a_yaml_path_directly(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "custom.yml"
            policy.write_text("modules: {}\n")
            self.assertEqual(find_policy(str(policy)), policy)

    def test_missing_explicit_policy_does_not_select_another_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "custom.yaml"
            missing.with_name("policy.yaml").touch()
            with self.assertRaises(FileNotFoundError):
                find_policy(str(missing))

    def test_find_policy_names_the_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            try:
                with self.assertRaises(FileNotFoundError) as raised:
                    find_policy(str(Path(directory) / "sandbox.bt"))
            finally:
                os.chdir(previous)
        self.assertIn("policy.yaml", str(raised.exception))

    @unittest.skipUnless(yaml, "PyYAML is not installed")
    def test_allow_file_resolves_names_for_the_requested_architecture(self):
        policy = self._policy(
            {
                "general_requirements": ["read", " write"],
                "/tmp/target_mod.py": ["write"],
            }
        )
        arm = set(write_allow_file(policy, arch="aarch64").read_text().splitlines())
        x86 = set(write_allow_file(policy, arch="x86_64").read_text().splitlines())
        self.assertIn("63\tgeneral_requirements", arm)
        self.assertIn("64\tgeneral_requirements", arm)
        self.assertIn("64\t/tmp/target_mod.py", arm)
        self.assertIn("0\tgeneral_requirements", x86)
        self.assertIn("1\tgeneral_requirements", x86)
        self.assertIn("1\t/tmp/target_mod.py", x86)

    @unittest.skipUnless(yaml, "PyYAML is not installed")
    def test_allow_file_keeps_long_module_names_and_rejects_unknown_syscalls(self):
        policy = self._policy(
            {
                _LONG_MODULE: ["write"],
                "/tmp/my module.py": ["read"],
            }
        )
        with patch("sys.stdout"):
            lines = write_allow_file(policy, arch="aarch64").read_text().splitlines()
        self.assertIn(f"64\t{_LONG_MODULE}", lines)
        self.assertIn("63\t/tmp/my module.py", lines)
        invalid = self._policy({_LONG_MODULE: ["not_a_syscall"]})
        with self.assertRaisesRegex(ValueError, "not_a_syscall"):
            write_allow_file(invalid, arch="aarch64")

    @unittest.skipUnless(yaml, "PyYAML is not installed")
    def test_empty_policy_writes_an_empty_allow_file(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.yaml"
            policy.write_text("modules: {}\n")
            self.assertEqual(write_allow_file(str(policy), arch="aarch64").read_text(), "")

    @unittest.skipUnless(yaml, "PyYAML is not installed")
    def test_trace_command_does_not_invoke_bpftrace(self):
        with _linux_loader():
            argv = trace_callback("/tmp/trace.log")(os.getpid(), "/tmp/libsecimport_sdt.so")
        self.assertEqual(argv[0], "/opt/secimport-loader")
        self.assertNotIn("bpftrace", argv)
        self.assertEqual(_flag(argv, "--mode"), "trace")
        self.assertEqual(_flag(argv, "--action"), "none")
        self.assertEqual(_flag(argv, "--pid"), str(os.getpid()))
        self.assertEqual(_flag(argv, "--usdt"), "/tmp/libsecimport_sdt.so")
        self.assertEqual(_flag(argv, "--output"), "/tmp/trace.log")
        self.assertNotIn("--allow", argv)
        self.assertTrue(Path(_flag(argv, "--names")).is_file())

    @unittest.skipUnless(yaml, "PyYAML is not installed")
    def test_sandbox_command_embeds_the_allowlist_and_the_action(self):
        policy = self._policy({"/tmp/target_mod.py": ["write"]})
        with _linux_loader():
            from secimport.backends.common.syscall_table import active_syscall_maps

            argv = sandbox_callback("/tmp/sandbox.log", policy, "kill")(os.getpid(), "/tmp/lib.so")
            write_number = active_syscall_maps()[1]["write"]
        self.assertEqual(_flag(argv, "--mode"), "sandbox")
        self.assertEqual(_flag(argv, "--action"), "kill")
        allow = Path(_flag(argv, "--allow")).read_text().splitlines()
        self.assertIn(f"{write_number}\t/tmp/target_mod.py", allow)
        self.assertNotIn("bpftrace", argv)

    def _policy(self, modules):
        directory = tempfile.mkdtemp()
        self.addCleanup(lambda: _remove_tree(directory))
        policy = Path(directory) / "policy.yaml"
        payload = {
            "modules": {
                name: {"destructive": True, "syscall_allowlist": syscalls}
                for name, syscalls in modules.items()
            }
        }
        policy.write_text(yaml.dump(payload))
        return str(policy)


class TestLinuxCLI(unittest.TestCase):
    def test_stop_and_kill_cannot_both_be_set(self):
        with self.assertRaises(ValueError):
            SecImportCLI.run(stop_on_violation=True, kill_on_violation=True)

    @patch("secimport.cli._call", return_value=7)
    def test_python_api_preserves_native_arguments_and_exit(self, call):
        self.assertEqual(SecImportCLI.run("example app.py", "profile.yaml", seccomp=True), 7)
        call.assert_called_once_with("run", "--python-interpreter", sys.executable,
                                     "--entrypoint", "example app.py", "--policy", "profile.yaml", "--seccomp")


def _flag(argv, name):
    return argv[argv.index(name) + 1]


def _remove_tree(directory):
    for path in Path(directory).rglob("*"):
        if path.is_file():
            path.unlink()
    Path(directory).rmdir()


class TestObjectSelection(unittest.TestCase):
    def test_object_path_follows_the_linux_architecture(self):
        with patch("sys.platform", "linux"), patch(
            "secimport.backends.common.syscall_table.platform.machine",
            return_value="aarch64",
        ):
            path = bpf_object_path()
        self.assertEqual(path.name, "secimport.aarch64.bpf.o")
        self.assertTrue(path.is_file())


if __name__ == "__main__":
    unittest.main()
