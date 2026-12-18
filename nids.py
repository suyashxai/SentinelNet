#!/usr/bin/env python3
"""Lightweight, defensive network intrusion and anomaly detector."""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import math
import os
import sys
import time
from collections import defaultdict, deque
from typing import Deque

from scapy.all import ARP, ICMP, IP, TCP, UDP, sniff
from scapy.error import Scapy_Exception


DEFAULT_TCP_WATCH_PORTS = {21, 23, 2323, 3389, 4444, 5900}
DEFAULT_UDP_WATCH_PORTS = {19, 53, 161, 1900, 5353}
STEALTH_FLAGS = {0x00: "NULL", 0x01: "FIN", 0x29: "XMAS"}


class Detector:
    """Track short-lived traffic behavior and emit rate-limited alerts."""

    def __init__(
        self,
        logger: logging.Logger,
        scan_window: float,
        scan_ports: int,
        syn_window: float,
        syn_threshold: int,
        icmp_window: float,
        icmp_threshold: int,
        alert_interval: float,
        tcp_watch_ports: set[int],
        udp_watch_ports: set[int],
    ) -> None:
        self.logger = logger
        self.scan_window = scan_window
        self.scan_ports = scan_ports
        self.syn_window = syn_window
        self.syn_threshold = syn_threshold
        self.icmp_window = icmp_window
        self.icmp_threshold = icmp_threshold
        self.alert_interval = alert_interval
        self.tcp_watch_ports = tcp_watch_ports
        self.udp_watch_ports = udp_watch_ports

        self.syn_events: dict[str, Deque[tuple[float, int]]] = defaultdict(deque)
        self.icmp_events: dict[str, Deque[float]] = defaultdict(deque)
        self.arp_mappings: dict[str, str] = {}
        self.last_alert: dict[tuple[str, str], float] = {}
        self.last_cleanup = time.monotonic()

    def _alert(self, rule: str, src: str, dst: str, detail: str) -> None:
        now = time.monotonic()
        key = (rule, src)
        if now - self.last_alert.get(key, float("-inf")) < self.alert_interval:
            return
        self.last_alert[key] = now
        event = {
            "event": "alert",
            "rule": rule,
            "source": src,
            "destination": dst,
            "detail": detail,
        }
        self.logger.warning(json.dumps(event, sort_keys=True))

    def _cleanup_old_sources(self, now: float) -> None:
        if now - self.last_cleanup < 60:
            return
        syn_cutoff = now - max(self.scan_window, self.syn_window)
        for source in list(self.syn_events):
            events = self.syn_events[source]
            while events and events[0][0] < syn_cutoff:
                events.popleft()
            if not events:
                del self.syn_events[source]

        icmp_cutoff = now - self.icmp_window
        for source in list(self.icmp_events):
            events = self.icmp_events[source]
            while events and events[0] < icmp_cutoff:
                events.popleft()
            if not events:
                del self.icmp_events[source]
        self.last_cleanup = now

    def inspect(self, packet) -> None:
        now = time.monotonic()
        self._cleanup_old_sources(now)

        if packet.haslayer(ARP):
            arp = packet[ARP]
            if arp.op in (1, 2):
                address, mac = str(arp.psrc), str(arp.hwsrc).lower()
                previous = self.arp_mappings.get(address)
                if previous is not None and previous != mac:
                    self._alert(
                        "arp_spoofing",
                        mac,
                        address,
                        "sender IP was previously associated with "
                        + previous
                        + "; observed "
                        + mac,
                    )
                self.arp_mappings[address] = mac

        if not packet.haslayer(IP):
            return

        source, destination = packet[IP].src, packet[IP].dst

        if packet.haslayer(ICMP) and packet[ICMP].type == 8:
            events = self.icmp_events[source]
            cutoff = now - self.icmp_window
            while events and events[0] < cutoff:
                events.popleft()
            events.append(now)
            if len(events) >= self.icmp_threshold:
                self._alert(
                    "icmp_ping_flood",
                    source,
                    destination,
                    "{} ICMP echo requests in {:.1f}s".format(
                        len(events), self.icmp_window
                    ),
                )

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            flags = int(tcp.flags)
            flag_name = STEALTH_FLAGS.get(flags & 0x3F)
            if flag_name is not None:
                self._alert(
                    "tcp_stealth_scan",
                    source,
                    destination,
                    "{} probe to TCP port {}".format(flag_name, tcp.dport),
                )

            if tcp.dport in self.tcp_watch_ports:
                self._alert(
                    "suspicious_tcp_port",
                    source,
                    destination,
                    "TCP destination port {}".format(tcp.dport),
                )

            if flags & 0x02 and not flags & 0x10:
                events = self.syn_events[source]
                cutoff = now - max(self.scan_window, self.syn_window)
                while events and events[0][0] < cutoff:
                    events.popleft()
                events.append((now, int(tcp.dport)))

                scan_cutoff = now - self.scan_window
                distinct_ports = {
                    port for timestamp, port in events if timestamp >= scan_cutoff
                }
                if len(distinct_ports) >= self.scan_ports:
                    self._alert(
                        "tcp_syn_port_scan",
                        source,
                        destination,
                        "{} distinct TCP destination ports in {:.1f}s".format(
                            len(distinct_ports), self.scan_window
                        ),
                    )

                syn_cutoff = now - self.syn_window
                syn_count = sum(timestamp >= syn_cutoff for timestamp, _ in events)
                if syn_count >= self.syn_threshold:
                    self._alert(
                        "tcp_syn_flood",
                        source,
                        destination,
                        "{} SYN packets in {:.1f}s".format(
                            syn_count, self.syn_window
                        ),
                    )

        if packet.haslayer(UDP) and packet[UDP].dport in self.udp_watch_ports:
            self._alert(
                "suspicious_udp_port",
                source,
                destination,
                "UDP destination port {}".format(packet[UDP].dport),
            )


def _positive_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _ports(value: str) -> set[int]:
    try:
        ports = {int(part.strip()) for part in value.split(",") if part.strip()}
    except ValueError as exc:
        raise argparse.ArgumentTypeError("use comma-separated port numbers") from exc
    if not ports or any(port < 1 or port > 65535 for port in ports):
        raise argparse.ArgumentTypeError("ports must be in the range 1-65535")
    return ports


def _has_capture_privileges() -> bool:
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _configure_logging(log_file: str) -> logging.Logger:
    logger = logging.getLogger("sentinelnet")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(console)
    logger.addHandler(file_handler)
    return logger


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Monitor packets on an authorized local network interface."
    )
    parser.add_argument(
        "-i", "--interface", required=True, help="interface to capture (for example eth0)"
    )
    parser.add_argument(
        "--log-file", default="nids_alerts.log", help="alert log path (default: %(default)s)"
    )
    parser.add_argument("--scan-window", type=_positive_float, default=10.0)
    parser.add_argument("--scan-ports", type=_positive_int, default=10)
    parser.add_argument("--syn-window", type=_positive_float, default=5.0)
    parser.add_argument("--syn-threshold", type=_positive_int, default=30)
    parser.add_argument("--icmp-window", type=_positive_float, default=5.0)
    parser.add_argument("--icmp-threshold", type=_positive_int, default=20)
    parser.add_argument("--alert-interval", type=_positive_float, default=10.0)
    parser.add_argument(
        "--tcp-watch-ports",
        type=_ports,
        default=DEFAULT_TCP_WATCH_PORTS,
        help="comma-separated watched TCP destination ports",
    )
    parser.add_argument(
        "--udp-watch-ports",
        type=_ports,
        default=DEFAULT_UDP_WATCH_PORTS,
        help="comma-separated watched UDP destination ports",
    )
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    logger = _configure_logging(args.log_file)

    if not _has_capture_privileges():
        logger.error(
            "Packet capture requires root/Administrator privileges and a capture "
            "driver (Npcap on Windows). Restart with elevated permissions."
        )
        return 2

    detector = Detector(
        logger=logger,
        scan_window=args.scan_window,
        scan_ports=args.scan_ports,
        syn_window=args.syn_window,
        syn_threshold=args.syn_threshold,
        icmp_window=args.icmp_window,
        icmp_threshold=args.icmp_threshold,
        alert_interval=args.alert_interval,
        tcp_watch_ports=args.tcp_watch_ports,
        udp_watch_ports=args.udp_watch_ports,
    )
    logger.info(
        json.dumps(
            {
                "event": "monitor_started",
                "interface": args.interface,
                "scan_threshold": args.scan_ports,
                "syn_threshold": args.syn_threshold,
                "icmp_threshold": args.icmp_threshold,
            },
            sort_keys=True,
        )
    )

    try:
        sniff(iface=args.interface, prn=detector.inspect, store=False)
    except KeyboardInterrupt:
        logger.info(json.dumps({"event": "monitor_stopped", "reason": "keyboard_interrupt"}))
    except (PermissionError, OSError, Scapy_Exception) as exc:
        logger.error("Capture failed on interface %r: %s", args.interface, exc)
        return 2
    finally:
        for handler in list(logger.handlers):
            handler.flush()
            handler.close()
            logger.removeHandler(handler)
    return 0


if __name__ == "__main__":
    sys.exit(main())
