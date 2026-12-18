# SentinelNet Capstone Project Report

## 1. Project Title

**SentinelNet: Automated Network Intrusion & Anomaly Detection System with Real-Time Alerting**

## 2. Project Objective & Description

### Problem statement

Small labs and learning environments often lack immediate visibility into network reconnaissance and unusual traffic rates. A port scan can precede an intrusion attempt, while bursts of TCP SYN or ICMP packets can indicate probing or resource pressure. Without timely monitoring, these behaviors may be difficult to identify from raw packet data alone.

### Objective

SentinelNet is a lightweight educational Network Intrusion Detection System (NIDS) that captures traffic on a selected network interface, applies signature and sliding-window behavioral rules, and produces rate-limited alerts in the console and a local log file.

### System workflow

1. The operator selects an authorized interface and starts packet capture with the required OS permissions.
2. Scapy delivers captured packets to SentinelNet's inspection callback.
3. The detector checks TCP flag signatures, watched TCP/UDP destination ports, ARP IP-to-MAC changes, and per-source TCP SYN/ICMP rates.
4. A sliding time window counts distinct TCP destination ports and packet bursts.
5. Matching rules emit structured JSON alerts to both console and `nids_alerts.log`. A per-rule, per-source interval suppresses repeated messages.
6. A bounded simulator generates test packets for the local loopback address so detection behavior can be demonstrated without probing another host.

This project is for authorized monitoring and controlled local testing. The included simulator sends only to `127.0.0.1`.

## 3. Technologies Used

| Technology | Purpose and justification |
|---|---|
| Python 3 | Readable, cross-platform implementation language with a standard logging library and a broad networking ecosystem. |
| Scapy | Packet capture and packet-layer parsing for TCP, UDP, ICMP, and ARP without requiring a heavyweight detection framework. |
| Nmap | Optional, widely used tool for generating bounded scans against the operator's own loopback host during verification. |
| Wireshark | Independent packet-level validation of the test traffic, TCP flags, and ICMP messages observed by the detector. |
| Linux / Windows lab tools | Linux `libpcap`-based capture or Windows Npcap provides the packet-capture backend; terminal privileges and interface tools support local setup and testing. |

The application uses only Scapy as a Python runtime dependency. Nmap and Wireshark are optional external tools for the project demonstration.

## 4. Screenshots with Explanation

Replace each placeholder with a real screenshot from the authorized local demo. Keep the interface name, timestamps, and terminal context visible where practical.

### Screenshot 1 — NIDS startup

**Placeholder:** `../screenshots/01-nids-startup.png`

Show `nids.py` starting with the selected interface and its configured thresholds. This confirms that the packet-capture process is active and that the operator selected the intended local lab interface. The startup event is also written to the configured alert log.

### Screenshot 2 — Simulated scan execution

**Placeholder:** `../screenshots/02-simulated-scan.png`

Show `simulate_traffic.py scan` (or a bounded Nmap scan against `127.0.0.1`) in a second terminal. The test is deliberately constrained to loopback so it validates the detector without scanning a third-party system.

### Screenshot 3 — Real-time port scan alert

**Placeholder:** `../screenshots/03-port-scan-alert.png`

Show the `tcp_syn_port_scan` alert in the detector terminal. The behavioral rule counts distinct TCP destination ports from the same source address within the configured sliding window; it does not depend on a single destination port being open.

### Screenshot 4 — Stealth scan / flood alert

**Placeholder:** `../screenshots/04-stealth-and-flood-alerts.png`

Show one or more `tcp_stealth_scan`, `tcp_syn_flood`, or `icmp_ping_flood` alerts from the bounded loopback demonstrations. The stealth signature checks NULL, FIN, and XMAS TCP flag patterns. The flood rules count packets per source over a short configurable interval. A small local test burst demonstrates rule operation but is not a real denial-of-service test.

### Screenshot 5 — Alert log output

**Placeholder:** `../screenshots/05-alert-log.png`

Show `nids_alerts.log` containing timestamped, structured JSON event data. The rule name, source, destination, and rule-specific detail make the event useful for review while the rate limiter reduces repeated console and file noise.

### Screenshot 6 — Wireshark packet verification

**Placeholder:** `../screenshots/06-wireshark-verification.png`

Show the corresponding loopback traffic in Wireshark. A filter such as `ip.addr == 127.0.0.1` can narrow the view. Expand the TCP flags or ICMP fields to confirm the packet signature and compare the packet sequence with the detector alert time.

## 5. Project Links

- **GitHub Repository:** `[Insert repository URL]`
- **Sample alert log / PCAP files:** `[Insert repository path or release URL; use only authorized lab captures]`
- **Scapy documentation:** <https://scapy.readthedocs.io/>
- **Nmap documentation:** <https://nmap.org/book/man.html>
- **MITRE ATT&CK T1046 — Network Service Discovery:** <https://attack.mitre.org/techniques/T1046/>
- **Video demonstration:** `[Insert video URL]`

## 6. Conclusion & Summary

SentinelNet demonstrates a modular packet-monitoring workflow that combines simple packet signatures with sliding-window behavioral thresholds and real-time console/file alerting. The local simulator and optional loopback Nmap tests provide a repeatable demonstration, while Wireshark offers an independent way to verify packet-level observations.

Threshold tuning is important: low thresholds can flag normal bursts or administrative activity, while high thresholds can delay or miss detection. Operators should establish a baseline for their own authorized environment, tune the scan/flood windows and counts, and validate changes with representative benign traffic. ARP IP-to-MAC changes are signals that require investigation; legitimate failover, address changes, or network maintenance can also cause them.

Future improvements could include IPv6 support, an expiring persistent ARP baseline, additional protocols and signatures, packet-loss metrics, configurable allowlists, and integration with a central alerting or event-management system. SentinelNet is an educational prototype and should not be treated as a production security control.
