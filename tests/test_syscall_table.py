import unittest

from secimport.backends.common.syscall_table import active_syscall_maps


class TestSyscallTable(unittest.TestCase):
    def test_x86_64_write_is_1(self):
        by_number, by_name = active_syscall_maps("x86_64")
        self.assertEqual(by_name["write"], 1)
        self.assertEqual(by_number[1], "write")
        self.assertEqual(by_name["read"], 0)

    def test_aarch64_write_is_64(self):
        by_number, by_name = active_syscall_maps("aarch64")
        self.assertEqual(by_name["write"], 64)
        self.assertEqual(by_number[64], "write")
        self.assertEqual(by_name["read"], 63)
        self.assertNotEqual(by_name["write"], by_name["read"])
