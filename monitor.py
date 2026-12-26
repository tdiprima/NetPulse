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


class BandwidthTracker:
    def __init__(self, max_points: int = MAX_HISTORY_POINTS):
        self._max_points = max_points
        self._history: list[dict] = []
        self._prev_counters = None
        self._prev_time = None
        self._lock = threading.Lock()

    def sample(self) -> dict:
        with self._lock:
            counters = psutil.net_io_counters()
            now = time.time()

            if self._prev_counters is None:
                self._prev_counters = counters
                self._prev_time = now
                return {"upload_speed": 0.0, "download_speed": 0.0, "timestamp": now}

            elapsed = now - self._prev_time
            if elapsed <= 0:
                elapsed = 1.0

            bytes_sent_delta = counters.bytes_sent - self._prev_counters.bytes_sent
            bytes_recv_delta = counters.bytes_recv - self._prev_counters.bytes_recv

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
    """Return (sent, received) summed over all interfaces, or None on failure.

    macOS gives psutil byte counters that wrap to zero every 4 GiB per
    interface. `netstat` gets the full values.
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
        if not rows:
            raise ValueError("no interface rows in output")
        return sum(int(row[-2]) for row in rows), sum(int(row[-5]) for row in rows)
    except (OSError, subprocess.SubprocessError, ValueError, IndexError) as err:
        logger.warning("Could not read netstat, byte totals may be too low: %s", err)
        return None


def get_traffic_totals() -> dict:
    counters = psutil.net_io_counters()
    bytes_sent, bytes_recv = counters.bytes_sent, counters.bytes_recv
    if platform.system() == "Darwin":
        bytes_sent, bytes_recv = _read_macos_byte_totals() or (bytes_sent, bytes_recv)

    return {
        "bytes_sent": bytes_sent,
        "bytes_recv": bytes_recv,
        "packets_sent": counters.packets_sent,
        "packets_recv": counters.packets_recv,
        "errors_in": counters.errin,
        "errors_out": counters.errout,
        "drops_in": counters.dropin,
        "drops_out": counters.dropout,
    }


def format_bytes(byte_count: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if byte_count < 1024:
            return f"{byte_count:.1f} {unit}"
        byte_count /= 1024
    return f"{byte_count:.1f} PB"
