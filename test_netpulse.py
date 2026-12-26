"""Run with: python -m unittest"""

import socket
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

import psutil

import app
import monitor
import ping_sweep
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


class BandwidthTests(unittest.TestCase):
    def test_concurrent_samples_do_not_interleave(self):
        active = threading.Lock()

        def counters():
            self.assertTrue(active.acquire(blocking=False), "sample() overlapped")
            time.sleep(0.01)
            active.release()
            return SimpleNamespace(bytes_sent=0, bytes_recv=0)

        tracker = monitor.BandwidthTracker()
        with patch.object(psutil, "net_io_counters", side_effect=counters), \
                ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda _: tracker.sample(), range(8)))
        self.assertEqual(len(tracker.get_history()), 7)


class ScanTests(unittest.TestCase):
    def test_overlapping_scans_share_one_result(self):
        started, finish = threading.Event(), threading.Event()
        found = [{"ip": "192.168.1.9"}]

        def slow_scan(_network):
            started.set()
            finish.wait(5)
            return found

        def post():
            return app.app.test_client().post("/api/devices/scan").get_json()

        with patch.object(app, "scan_network", side_effect=slow_scan) as scan, \
                patch.object(app, "guess_network_cidr", return_value="192.168.1.0/24"), \
                patch.object(app, "cached_devices", []), \
                ThreadPoolExecutor(2) as pool:
            first = pool.submit(post)
            self.assertTrue(started.wait(5))
            second = pool.submit(post)
            time.sleep(0.1)  # Let the second request reach the lock.
            finish.set()
            expected = {"count": 1, "devices": found}
            self.assertEqual(first.result(5), expected)
            self.assertEqual(second.result(5), expected)
        scan.assert_called_once()


class ListHostsTests(unittest.TestCase):
    def test_limit_checked_before_expanding(self):
        self.assertEqual(len(ping_sweep.list_hosts("10.0.0.0/22")), 1022)
        self.assertEqual(ping_sweep.list_hosts("10.0.0.1/32"), ["10.0.0.1"])
        with patch("ipaddress.IPv4Network.hosts", side_effect=AssertionError("expanded")):
            with self.assertRaises(ValueError):
                ping_sweep.list_hosts("10.0.0.0/8")


if __name__ == "__main__":
    unittest.main()
