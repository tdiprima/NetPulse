"""Run with: python -m unittest"""

import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import psutil

import monitor
from vendors import RANDOMIZED_VENDOR, UNKNOWN_VENDOR, lookup_vendor


class VendorTests(unittest.TestCase):
    def test_known_prefix_beats_randomized_check(self):
        self.assertEqual(lookup_vendor("52:54:00:11:22:33"), "QEMU/KVM")
        self.assertEqual(lookup_vendor("da:4f:10:77:88:99"), RANDOMIZED_VENDOR)
        self.assertEqual(lookup_vendor("10:20:30:aa:bb:cc"), UNKNOWN_VENDOR)


class ConnectionTests(unittest.TestCase):
    def _connections(self, **process_patch):
        udp = SimpleNamespace(
            fd=3, family=socket.AF_INET, type=socket.SOCK_DGRAM,
            laddr=SimpleNamespace(ip="127.0.0.1", port=53), raddr=(),
            status="NONE", pid=42,
        )
        with patch.object(psutil, "net_connections", return_value=[udp]), \
                patch.object(psutil, "Process", **process_patch):
            return monitor.get_active_connections()

    def test_udp_included_with_process_name(self):
        process = SimpleNamespace(name=lambda: "dnsd")
        [conn] = self._connections(return_value=process)
        self.assertEqual((conn["type"], conn["process"]), ("UDP", "dnsd"))

    def test_exited_process_keeps_connection(self):
        [conn] = self._connections(side_effect=psutil.NoSuchProcess(42))
        self.assertEqual(conn["process"], "")


if __name__ == "__main__":
    unittest.main()
