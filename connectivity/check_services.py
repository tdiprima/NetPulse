"""
Localhost Availability Checker (Because Nothing Wastes Time Like a Dead Service)
This script checks if all my dev services are alive
"""

import socket


def check_port(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex((host, port)) == 0


services = {
    "Postgres": ("127.0.0.1", 5432),
    "Redis": ("127.0.0.1", 6379),
    "API": ("127.0.0.1", 8000),
}

for name, (host, port) in services.items():
    status = "UP" if check_port(host, port) else "DOWN"
    print(f"{name} → {status}")
