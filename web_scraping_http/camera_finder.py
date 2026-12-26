"""
Detect Hidden Cameras on Your WiFi
Paranoid? You should be.

Finds *network* cameras (IP cams on the LAN) by MAC vendor.
A laptop's built-in webcam has no IP or MAC, so it never shows up here.

Run as root:  sudo python my_scapy1.py [ip_range]
"""

import sys

import scapy.all as scapy

# shortcut: vendor-name match only, so a camera on a generic WiFi chip
# (Espressif, Realtek) is missed. Upgrade to port probing (554/RTSP) if needed.
CAMERA_VENDORS = (
    "hikvision", "dahua", "axis comm", "wyze", "arlo", "ring llc", "nest labs",
    "reolink", "amcrest", "foscam", "ezviz", "eufy", "anker", "tp-link",
    "blink", "lorex", "swann", "ubiquiti", "vivotek", "hanwha", "uniview",
)  # fmt: skip


def is_camera_vendor(vendor):
    vendor = vendor.lower()
    return any(name in vendor for name in CAMERA_VENDORS)


def detect_cameras(ip_range="192.168.1.1/24"):
    # ARP must ride in a broadcast Ethernet frame, or srp() gets no replies
    req = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=ip_range)
    ans, _ = scapy.srp(req, timeout=2, verbose=False)
    print(f"{len(ans)} devices answered on {ip_range}")
    for _, packet in ans:
        vendor = scapy.conf.manufdb._get_manuf(packet.hwsrc)
        flag = "Possible camera:" if is_camera_vendor(vendor) else "  "
        print(flag, packet.psrc, packet.hwsrc, vendor)


if __name__ == "__main__":
    assert is_camera_vendor("Hangzhou Hikvision Digital Technology Co.,Ltd.")
    assert not is_camera_vendor("Apple, Inc.")
    detect_cameras(*sys.argv[1:2])
