"""Policy and argument errors must leave existing evidence intact."""

import tempfile
import unittest
from pathlib import Path


class TestPolicyOutputs(unittest.TestCase):
    def test_build_refuses_to_overwrite_its_input(self):
        from secimport.cli import SecImportCLI

        with tempfile.TemporaryDirectory() as folder:
            trace = Path(folder) / "trace.log"
            original = "@modules_syscalls[app.py, write]: 1\n"
            trace.write_text(original)
            with self.assertRaises(ValueError):
                SecImportCLI.build(str(trace), output_yaml_file=str(trace))
            self.assertEqual(trace.read_text(), original)
