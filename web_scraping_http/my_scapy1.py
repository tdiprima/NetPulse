"""
Detect Hidden Cameras on Your WiFi
Paranoid? You should be.
"""

import scapy.all as scapy


def detect_cameras(ip_range="192.168.1.1/24"):
    req = scapy.ARP(pdst=ip_range)
    ans, _ = scapy.srp(req, timeout=2, verbose=False)
    for _, packet in ans:
        if "camera" in packet.psrc.lower() or "cam" in packet.hwsrc.lower():
            print("Possible camera:", packet.psrc, packet.hwsrc)


detect_cameras()
