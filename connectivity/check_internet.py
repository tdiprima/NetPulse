"""
Check Internet Connection
Ever waited 15 minutes debugging an API call
just to realize your Wi-Fi was off?
"""

import urllib.error
import urllib.request
import socket


def is_connected1():
    try:
        urllib.request.urlopen("http://httpbin.org/get", timeout=3)
        return True
    except urllib.error.URLError:
        return False



def is_connected2():
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=3)
        return True
    except OSError:
        return False

print("Connected?", is_connected2())
