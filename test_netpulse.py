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
import scanner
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


class TrafficTotalsTests(unittest.TestCase):
    NETSTAT = """\
Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                            10     0        100       10     0        200     0
lo0        16384 127           127.0.0.1             10     -        100       10     -        200     -
en0        1500  <Link#6>    1e:9d:6c:58:96:20 23982120     0 30117559900  4257977     0 1296204768     0
utun4*     1400  <Link#18>                      1505326     0 1321923494   595053     0  119010468     0
"""

    def _totals(self, **run_patch):
        wrapped = SimpleNamespace(
            bytes_sent=1, bytes_recv=2, packets_sent=7, packets_recv=0,
            errin=0, errout=0, dropin=0, dropout=0,
        )
        with patch.object(monitor.platform, "system", return_value="Darwin"), \
                patch.object(psutil, "net_io_counters",
                             return_value={"en0": wrapped, "lo0": wrapped}), \
                patch.object(monitor.subprocess, "run", **run_patch):
            totals = monitor.get_traffic_totals()
        self.assertEqual(totals["packets_sent"], 7)  # en0 only, not lo0
        return totals["bytes_sent"], totals["bytes_recv"]

    def test_macos_uses_full_netstat_counters_of_physical_interfaces(self):
        output = SimpleNamespace(stdout=self.NETSTAT)
        self.assertEqual(self._totals(return_value=output), (1296204768, 30117559900))

    def test_macos_falls_back_to_psutil(self):
        with self.assertLogs("monitor", "WARNING"):
            self.assertEqual(self._totals(side_effect=FileNotFoundError), (1, 2))


class BandwidthTests(unittest.TestCase):
    def test_concurrent_samples_do_not_interleave(self):
        active = threading.Lock()

        def counters():
            self.assertTrue(active.acquire(blocking=False), "sample() overlapped")
            time.sleep(0.01)
            active.release()
            return 0, 0

        tracker = monitor.BandwidthTracker()
        with patch.object(monitor, "MIN_SAMPLE_SECONDS", 0), \
                patch.object(monitor, "_read_byte_totals", side_effect=counters), \
                ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda _: tracker.sample(), range(8)))
        self.assertEqual(len(tracker.get_history()), 7)

    def test_speeds_are_separate_and_never_negative(self):
        tracker = monitor.BandwidthTracker()
        totals = [(0, 0), (1024, 4096), (0, 0)]
        with patch.object(monitor, "MIN_SAMPLE_SECONDS", 0), \
                patch.object(monitor, "_read_byte_totals", side_effect=totals):
            tracker.sample()
            rising, dropped = tracker.sample(), tracker.sample()
        self.assertGreater(rising["upload_speed"], 0)
        self.assertGreater(rising["download_speed"], rising["upload_speed"])
        self.assertEqual((dropped["upload_speed"], dropped["download_speed"]), (0.0, 0.0))

    def test_early_sample_returns_last_point(self):
        tracker = monitor.BandwidthTracker()
        with patch.object(monitor, "_read_byte_totals", return_value=(0, 0)) as read:
            first, early = tracker.sample(), tracker.sample()
        read.assert_called_once()
        self.assertEqual((early["upload_speed"], tracker.get_history()), (0.0, []))
        self.assertEqual(first["download_speed"], 0.0)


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

    def test_failed_scan_is_an_error_for_everyone_then_recovers(self):
        started, finish = threading.Event(), threading.Event()

        def crash(_network):
            started.set()
            finish.wait(5)
            raise RuntimeError("boom")

        def post():
            return app.app.test_client().post("/api/devices/scan")

        with patch.object(app, "scan_network", side_effect=crash) as scan, \
                patch.object(app, "guess_network_cidr", return_value="192.168.1.0/24"), \
                patch.object(app, "cached_devices", [{"ip": "192.168.1.9"}]), \
                self.assertLogs("app", "ERROR"), \
                ThreadPoolExecutor(2) as pool:
            first = pool.submit(post)
            self.assertTrue(started.wait(5))
            second = pool.submit(post)
            time.sleep(0.1)  # Let the second request reach the lock.
            finish.set()
            for response in (first.result(5), second.result(5)):
                self.assertEqual(response.status_code, 500)
                self.assertNotIn("boom", response.get_data(as_text=True))
            scan.assert_called_once()

            scan.side_effect = None
            scan.return_value = []
            self.assertEqual(post().status_code, 200)


class ScanTimeLimitTests(unittest.TestCase):
    def test_broadcast_arp_skips_huge_network(self):
        with patch.object(scanner.os, "geteuid", return_value=0), \
                patch("scapy.all.srp", return_value=([], [])) as srp:
            scanner.scan_network_arp("10.0.0.0/8")
            srp.assert_not_called()
            scanner.scan_network_arp("10.0.0.0/20")
            srp.assert_called_once()

    def test_slow_hostname_is_abandoned(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def resolve(ip):
            if ip == "192.168.1.2":
                release.wait(5)
            return "name"

        with patch.object(scanner, "_resolve_hostname", side_effect=resolve), \
                patch.object(scanner, "HOSTNAME_LOOKUP_DEADLINE_SECONDS", 0.2):
            names = scanner._resolve_hostnames(["192.168.1.1", "192.168.1.2"])
        self.assertEqual(names, {"192.168.1.1": "name", "192.168.1.2": ""})


class ListHostsTests(unittest.TestCase):
    def test_limit_checked_before_expanding(self):
        self.assertEqual(len(ping_sweep.list_hosts("10.0.0.0/22")), 1022)
        self.assertEqual(ping_sweep.list_hosts("10.0.0.1/32"), ["10.0.0.1"])
        with patch("ipaddress.IPv4Network.hosts", side_effect=AssertionError("expanded")):
            with self.assertRaises(ValueError):
                ping_sweep.list_hosts("10.0.0.0/8")


if __name__ == "__main__":
    unittest.main()
