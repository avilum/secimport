import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from secimport.backends.common.instrumentation_backend import InstrumentationBackend
from secimport.backends.common.utils import (
    build_module_sandbox_from_yaml_template,
)

from secimport.sandbox_helper import secure_import

EXAMPLE_SYSCALL_LIST = """
access
chdir
""".split()


class TestSecImport(unittest.TestCase):
    @patch("secimport.backends.ebpf.native.supervise_import", return_value=True)
    def test_import_starts_supervision(self, start):
        module = secure_import("urllib", backend=InstrumentationBackend.EBPF)
        self.assertEqual(module.__name__, "urllib")
        start.assert_called_once()

    @patch("secimport.backends.ebpf.native.supervise_import", return_value=False)
    def test_failed_supervisor_aborts_the_import(self, start):
        with self.assertRaises(RuntimeError):
            secure_import("urllib", backend=InstrumentationBackend.EBPF)

    def test_build_module_sandbox_from_yaml_template(self):
        example_yaml = """
modules:
  requests:
    destructive: true
    syscall_allowlist:
      - fchmod
      - ioctl
  fastapi:
    destructive: true
    syscall_allowlist:
      - bind
      - fchmod
  uvicorn:
    destructive: true
    syscall_allowlist:
      - getpeername
      - getpgrp
        """
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.yaml"
            policy.write_text(example_yaml)
            for backend in (InstrumentationBackend.EBPF, InstrumentationBackend.DTRACE):
                with self.subTest(backend=backend):
                    script = build_module_sandbox_from_yaml_template(policy, backend)
                    for name in ("fastapi", "requests", "uvicorn"):
                        self.assertIn(name, script)
                    self.assertNotIn("###SUPERVISED_MODULES_PROBES###", script)


if __name__ == "__main__":
    unittest.main()
