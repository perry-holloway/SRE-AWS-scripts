#!/usr/bin/env python3
"""
Return the top 5 most frequently requested IP addresses from an Apache/Nginx
access log file.

Standard access log lines usually start with the client IP:
  203.0.113.10 - - [18/Jun/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1234

Usage:
  python top_ip_addresses.py access.log
  python top_ip_addresses.py access.log --top 10
"""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path


def top_requested_ips(log_file: str | Path, limit: int = 5) -> list[tuple[str, int]]:
    """
    Parse an Apache/Nginx access log and return the most frequent client IPs.
    """
    ip_counts: Counter[str] = Counter()

    with Path(log_file).open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue

            ip_address = line.split()[0]
            ip_counts[ip_address] += 1

    return ip_counts.most_common(limit)


def main() -> int:
    parser = argparse.ArgumentParser(description="Print the top requested IP addresses from an access log.")
    parser.add_argument("log_file", type=Path, help="Path to Apache/Nginx access log file.")
    parser.add_argument("--top", type=int, default=5, help="Number of IP addresses to return. Default: 5.")
    args = parser.parse_args()

    for ip_address, count in top_requested_ips(args.log_file, args.top):
        print(f"{ip_address} {count}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
