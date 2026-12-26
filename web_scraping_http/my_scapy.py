"""
Auto-Detect WiFi Leeches (Find Who's Using Your Internet)

Discovers all active devices on the 192.168.1.x network by sending ARP
requests to each possible IP address and collecting responses from devices
that are present and powered on.
"""

import scapy.all as scapy


def scan(ip):
    arp_req = scapy.ARP(pdst=ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_req_broadcast = broadcast / arp_req
    # scapy.srp() sends a packet and waits for a response
    answered = scapy.srp(arp_req_broadcast, timeout=2, verbose=False)[0]
    for _, packet in answered:
        print(f"IP: {packet.psrc} | MAC: {packet.hwsrc}")


scan("192.168.1.1/24")  # WiFi router's default gateway address

# 192.168.1.1 is the IP address, and /24 indicates a subnet mask of 255.255.255.0,
# meaning the network includes addresses from 192.168.1.0 to 192.168.1.255.
