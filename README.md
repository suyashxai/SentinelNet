# SentinelNet

SentinelNet is a lightweight educational Network Intrusion Detection System (NIDS). It monitors packets on one selected interface, detects common scan and flood patterns plus selected suspicious packet signatures, and writes rate-limited alerts to the console and a log file.

> **Use only on systems and networks you own or are explicitly authorized to monitor.** The included simulator has no target option and sends only bounded test traffic to `127.0.0.1`.

## Architecture

```text
Network interface
      |
      v
Scapy sniff() --> Packet inspection --> Sliding-window + signature rules
                                           |
                                           v
                                  Rate-limited JSON alerts
                                     /             \
                                Console       nids_alerts.log
```

## Detection rules

- TCP SYN port scan: distinct destination ports from one source within a configurable window.
- TCP SYN flood and ICMP echo-request burst: packet counts per source within configurable windows.
- TCP NULL, FIN, and XMAS flag patterns.
- ARP sender-IP-to-MAC changes observed during this process (a useful signal, not proof by itself, of spoofing).
- Configurable watched TCP and UDP destination ports.

The default thresholds are deliberately conservative demo values; tune them for the monitored network to reduce false positives.

## Prerequisites

- Python 3.9 or newer.
- Scapy and its packet-capture backend.
- Linux: `libpcap`/`tcpdump` capture support and root privileges (or suitable capture capabilities).
- Windows: Npcap installed, with packet capture permitted; run the terminal as Administrator.
- Optional: Nmap and Wireshark for the guided verification steps.

## Installation

```text
cd sentinelnet
python -m venv .venv
```

Activate the virtual environment:

```text
# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.\.venv\Scripts\Activate.ps1
```

Install the single Python dependency:

```text
python -m pip install -r requirements.txt
```

Find an interface name with `ip link` (Linux), `ipconfig` (Windows), or Scapy's interface listing:

```text
python -c "from scapy.all import show_interfaces; show_interfaces()"
```

## Run the detector

Choose an interface that you are authorized to monitor. Elevated privileges are required for packet capture.

```text
# Linux example
sudo .venv/bin/python nids.py --interface eth0

# Windows PowerShell example (Administrator)
python .\nids.py --interface "Ethernet"
```

Alerts are written to `nids_alerts.log` by default. Choose a different path with `--log-file`. Thresholds can be adjusted as shown:

```text
python nids.py --interface lo --log-file demo.log --scan-window 10 --scan-ports 10 --syn-window 5 --syn-threshold 30 --icmp-window 5 --icmp-threshold 20 --alert-interval 10
```

Use the appropriate interface name for your OS (often `lo` on Linux and `Loopback`/a Npcap loopback interface on Windows). The program reports capture errors rather than silently continuing.

## Safe local demo

Keep the detector running in one elevated terminal. In a second terminal, run one or all built-in tests:

```text
python simulate_traffic.py scan
python simulate_traffic.py stealth
python simulate_traffic.py syn-flood
python simulate_traffic.py icmp-flood
python simulate_traffic.py all
```

The simulator sends only to `127.0.0.1`, sends 10 packets/second for its larger bursts, and is intentionally not configurable with a remote target. Platform packet-injection behavior can differ; if the host does not capture its own loopback injection, use Nmap or a dedicated isolated lab as described below.

### Equivalent local verification commands

These are optional and must be run only against your own machine's loopback interface:

```text
# Bounded Nmap TCP SYN scan (loopback only)
nmap -sS -p 41000-41011 127.0.0.1

# Bounded Nmap NULL-flag scan (loopback only; requires privileges)
nmap -sN -p 41000-41011 127.0.0.1

# Ordinary, rate-limited ICMP echo requests (Linux)
ping -c 25 -i 0.1 127.0.0.1

# Windows PowerShell: 25 pings, 100 ms timeout
ping -n 25 -w 100 127.0.0.1
```

For Nmap to generate a SYN port scan, execute the detector on an interface/path that observes local traffic. Never replace `127.0.0.1` with a third-party address.

## Screenshots to capture

- Detector startup with the selected interface and configured thresholds.
- The safe loopback simulator or local Nmap command in the second terminal.
- A TCP SYN port-scan alert in the detector console.
- A stealth scan and an ICMP/SYN burst alert.
- `nids_alerts.log` showing structured alert records.
- Wireshark showing the corresponding loopback packets and flags.

## Project layout

```text
sentinelnet/
├── .gitignore
├── README.md
├── nids.py
├── requirements.txt
├── simulate_traffic.py
├── docs/
│   └── CAPSTONE_REPORT.md
└── screenshots/
```

The `screenshots/` directory is intentionally empty; add your own demo captures before submission.

## Limitations

This is a teaching prototype, not a replacement for a production NIDS. It has no stream reassembly, persistent ARP baseline, IPv6 rules, distributed correlation, or advanced evasion handling. Packet loss, interface selection, OS capture behavior, and threshold selection affect results. Alerts are indicators for investigation rather than proof of malicious activity.
