# NetPulse 📈

What's on your network? Who's eating all the bandwidth? Why is that random device connected?

NetPulse is a lightweight, real-time network monitoring dashboard built with Python. It gives you visibility into your network without the headache of setting up an entire monitoring stack. Just run it, open your browser, and see what's happening.

## ✨ Features

- 📊 **Live bandwidth** — track upload and download speeds.
- 🔍 **Device discovery** — find devices, IPs, MAC addresses, vendors, and hostnames.
- 🌐 **Network interfaces** — monitor link status, speed, and addresses.
- 🔗 **Active connections** — inspect TCP/UDP sockets and owning processes.
- 📦 **Traffic stats** — track bytes, packets, errors, and drops.
- ⚡ **REST API** — integrate with your own tools and scripts.
- 🌙 **Dark mode** — because obviously.

The dashboard refreshes every two seconds.

## 🚀 Quick Start

**Requirements:** Python 3.10+, Linux, and root privileges for full network visibility.

Install dependencies:

```bash
uv sync
```

Fire it up:

```bash
sudo python app.py
```

Open **http://127.0.0.1:5000** and you're in business.

## ⚙️ Configuration

Customize everything through environment variables:

| Variable | Default |
|---|---|
| `NETPULSE_HOST` | `127.0.0.1` |
| `NETPULSE_PORT` | `5000` |
| `NETPULSE_NETWORK` | `192.168.1.0/24` |
| `NETPULSE_BW_INTERVAL` | `1.0` |
| `NETPULSE_MAX_HISTORY` | `120` |
| `NETPULSE_LOG_LEVEL` | `INFO` |
| `NETPULSE_DEBUG` | `false` |

## 🔌 API Endpoints

| Method | Endpoint |
|---|---|
| GET | `/api/bandwidth` |
| GET | `/api/bandwidth/history` |
| GET | `/api/interfaces` |
| GET | `/api/connections` |
| GET | `/api/traffic` |
| GET | `/api/devices` |
| POST | `/api/devices/scan` |

## 🛠️ Tech Stack

- **[Flask](https://github.com/pallets/flask/)** — web server and REST API.
- **[Scapy](https://github.com/secdev/scapy)** — network discovery.
- **[psutil](https://github.com/giampaolo/psutil)** — network and system statistics.
- **[socket](https://docs.python.org/3/library/socket.html)** — networking interface.
- **HTML5 Canvas** — live bandwidth charts.

<br>
