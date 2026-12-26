import collections
import logging
import platform
import subprocess
import threading
import time

import psutil

from config import MAX_HISTORY_POINTS

logger = logging.getLogger(__name__)

NETSTAT_TIMEOUT_SECONDS = 5

# A speed measured over a shorter window than this is mostly noise.
MIN_SAMPLE_SECONDS = 0.5

# Loopback counts every byte as both sent and received. A tunnel repeats bytes
# that the physical interface under it already counted.
SKIPPED_INTERFACE_PREFIXES = ("lo", "utun", "tun", "tap", "ipsec", "ppp", "wg", "gif", "stf")


class BandwidthTracker:
    def __init__(self, max_points: int = MAX_HISTORY_POINTS):
        self._max_points = max_points
        self._history: list[dict] = []
        self._prev_counters = None
        self._prev_time = None
        self._lock = threading.Lock()

    def sample(self) -> dict:
        with self._lock:
            now = time.time()
            idle = {"upload_speed": 0.0, "download_speed": 0.0, "timestamp": now}

            if self._prev_counters is None:
                self._prev_counters = _read_byte_totals()
                self._prev_time = now
                return idle

            # The background loop and the API both sample. A call that comes
            # too soon gets the last point, not a new one from a tiny window.
            # A negative value means the clock went back: sample again.
            elapsed = now - self._prev_time
            if 0 <= elapsed < MIN_SAMPLE_SECONDS:
                return self._history[-1] if self._history else idle

            counters = _read_byte_totals()
            if elapsed <= 0:
                elapsed = 1.0

            # Totals drop when a counter wraps or an interface goes away.
            bytes_sent_delta = max(0, counters[0] - self._prev_counters[0])
            bytes_recv_delta = max(0, counters[1] - self._prev_counters[1])

            upload_kbps = (bytes_sent_delta / 1024) / elapsed
            download_kbps = (bytes_recv_delta / 1024) / elapsed

            self._prev_counters = counters
            self._prev_time = now

            point = {
                "upload_speed": round(upload_kbps, 2),
                "download_speed": round(download_kbps, 2),
                "timestamp": now,
            }
            self._history.append(point)
            if len(self._history) > self._max_points:
                self._history = self._history[-self._max_points:]

            return point

    def get_history(self) -> list[dict]:
        with self._lock:
            return list(self._history)


def get_interface_stats() -> list[dict]:
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    interfaces = []

    for name, stat in stats.items():
        iface = {
            "name": name,
            "is_up": stat.isup,
            "speed_mbps": stat.speed,
            "mtu": stat.mtu,
            "addresses": [],
        }

        if name in addrs:
            for addr in addrs[name]:
                if addr.family.name in ("AF_INET", "AF_INET6"):
                    iface["addresses"].append({
                        "family": addr.family.name,
                        "address": addr.address,
                        "netmask": addr.netmask,
                    })

        interfaces.append(iface)

    return interfaces


def _process_name(pid: int | None) -> str:
    """Return the process name, or "" if it is unknown, gone or off limits."""
    if pid is None:
        return ""
    try:
        return psutil.Process(pid).name()
    except psutil.Error:
        return ""


def get_active_connections() -> list[dict]:
    connections = []
    process_names: dict[int | None, str] = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.pid not in process_names:
                process_names[conn.pid] = _process_name(conn.pid)

            entry = {
                "fd": conn.fd,
                "family": "IPv4" if conn.family.value == 2 else "IPv6",
                "type": "TCP" if conn.type.value == 1 else "UDP",
                "local_addr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                "remote_addr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "",
                "status": conn.status,
                "pid": conn.pid,
                "process": process_names[conn.pid],
            }
            connections.append(entry)
    except psutil.AccessDenied:
        logger.warning("Access denied reading connections — run with elevated privileges for full data")

    return connections


def _read_macos_byte_totals() -> tuple[int, int] | None:
    """Return (sent, received) summed over counted interfaces, or None on failure.

    macOS gives psutil byte counters that wrap to zero every 4 GiB per
    interface and move in 1 KiB steps. `netstat` gets the full, exact values.
    """
    try:
        result = subprocess.run(
            ["netstat", "-ibn"],
            capture_output=True,
            text=True,
            timeout=NETSTAT_TIMEOUT_SECONDS,
            check=True,
        )
        # One <Link#N> row per interface. Index from the right, because the
        # Address column can be blank: ... Ibytes Opkts Oerrs Obytes Coll
        rows = [line.split() for line in result.stdout.splitlines() if "<Link#" in line]
        rows = [row for row in rows if not row[0].startswith(SKIPPED_INTERFACE_PREFIXES)]
        if not rows:
            raise ValueError("no interface rows in output")
        return sum(int(row[-2]) for row in rows), sum(int(row[-5]) for row in rows)
    except (OSError, subprocess.SubprocessError, ValueError, IndexError) as err:
        logger.warning("Could not read netstat, byte totals may be too low: %s", err)
        return None


def _read_byte_totals() -> tuple[int, int]:
    """Return (sent, received) summed over physical interfaces."""
    if platform.system() == "Darwin":
        totals = _read_macos_byte_totals()
        if totals:
            return totals
    counted = _read_counted_interfaces()
    return sum(c.bytes_sent for c in counted), sum(c.bytes_recv for c in counted)


def _read_counted_interfaces() -> list:
    return [
        counters
        for name, counters in psutil.net_io_counters(pernic=True).items()
        if not name.startswith(SKIPPED_INTERFACE_PREFIXES)
    ]


def get_traffic_totals() -> dict:
    counted = _read_counted_interfaces()
    bytes_sent, bytes_recv = _read_byte_totals()

    return {
        "bytes_sent": bytes_sent,
        "bytes_recv": bytes_recv,
        "packets_sent": sum(c.packets_sent for c in counted),
        "packets_recv": sum(c.packets_recv for c in counted),
        "errors_in": sum(c.errin for c in counted),
        "errors_out": sum(c.errout for c in counted),
        "drops_in": sum(c.dropin for c in counted),
        "drops_out": sum(c.dropout for c in counted),
    }


def format_bytes(byte_count: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if byte_count < 1024:
            return f"{byte_count:.1f} {unit}"
        byte_count /= 1024
    return f"{byte_count:.1f} PB"
