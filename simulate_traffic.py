#!/usr/bin/env python3
"""Generate small, bounded test bursts addressed only to IPv4 loopback."""

import argparse
import time

from scapy.all import ICMP, IP, TCP, send


LOOPBACK = "127.0.0.1"
PACKET_DELAY = 0.1


def _send(packet) -> None:
    send(packet, verbose=False)
    time.sleep(PACKET_DELAY)


def port_scan() -> None:
    print("Sending 12 loopback TCP SYN probes...")
    for port in range(41000, 41012):
        _send(IP(dst=LOOPBACK) / TCP(dport=port, flags="S"))


def stealth_scan() -> None:
    print("Sending bounded loopback NULL, FIN, and XMAS probes...")
    for flags in ("", "F", "FPU"):
        _send(IP(dst=LOOPBACK) / TCP(dport=41000, flags=flags))


def syn_flood() -> None:
    print("Sending 32 loopback TCP SYN packets at 10 packets/second...")
    for index in range(32):
        _send(IP(dst=LOOPBACK) / TCP(dport=42000 + index, flags="S"))


def icmp_burst() -> None:
    print("Sending 25 loopback ICMP echo requests at 10 packets/second...")
    for sequence in range(25):
        _send(IP(dst=LOOPBACK) / ICMP(seq=sequence))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Send a small test burst to 127.0.0.1 only; no target option is provided."
    )
    parser.add_argument(
        "test",
        choices=("scan", "stealth", "syn-flood", "icmp-flood", "all"),
        help="bounded test to run against this computer's loopback interface",
    )
    selected = parser.parse_args().test
    tests = {
        "scan": port_scan,
        "stealth": stealth_scan,
        "syn-flood": syn_flood,
        "icmp-flood": icmp_burst,
    }

    if selected == "all":
        for test in tests.values():
            test()
    else:
        tests[selected]()
    print("Done. All generated packet destinations were 127.0.0.1.")


if __name__ == "__main__":
    main()
