#!/usr/bin/env python3
"""
Analyze simple access logs by endpoint.

Expected log format:
  2024-03-15T08:23:11Z GET /api/users 200 142ms

Output:
  - Total request count per endpoint
  - 5xx error rate per endpoint
  - Average response time per endpoint in ms
  - Warning flag when average response time exceeds 1000 ms

Usage:
  python endpoint_log_analyzer.py access.log
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path


WARNING_THRESHOLD_MS = 1000


@dataclass
class EndpointStats:
    total_requests: int = 0
    error_count: int = 0
    total_response_ms: int = 0

    @property
    def error_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return (self.error_count / self.total_requests) * 100

    @property
    def average_response_ms(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.total_response_ms / self.total_requests

    @property
    def is_slow(self) -> bool:
        return self.average_response_ms > WARNING_THRESHOLD_MS


def parse_line(line: str) -> tuple[str, int, int]:
    """
    Return endpoint, status code, and response time in ms.
    """
    parts = line.split()
    if len(parts) != 5:
        raise ValueError(f"invalid log line: {line!r}")

    _, _method, endpoint, status_text, response_text = parts
    status_code = int(status_text)
    response_ms = int(response_text.removesuffix("ms"))
    return endpoint, status_code, response_ms


def analyze_log(path: Path) -> dict[str, EndpointStats]:
    stats_by_endpoint: dict[str, EndpointStats] = {}

    with path.open("r", encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                endpoint, status_code, response_ms = parse_line(line)
            except ValueError as exc:
                raise ValueError(f"line {line_number}: {exc}") from exc

            stats = stats_by_endpoint.setdefault(endpoint, EndpointStats())
            stats.total_requests += 1
            stats.total_response_ms += response_ms
            if 500 <= status_code <= 599:
                stats.error_count += 1

    return stats_by_endpoint


def print_report(stats_by_endpoint: dict[str, EndpointStats]) -> None:
    print(f"{'Endpoint':<20} {'Requests':>8} {'Error Rate':>12} {'Avg ms':>10} {'Warning':>10}")
    print("-" * 66)

    for endpoint in sorted(stats_by_endpoint):
        stats = stats_by_endpoint[endpoint]
        warning = "SLOW" if stats.is_slow else ""
        print(
            f"{endpoint:<20} "
            f"{stats.total_requests:>8} "
            f"{stats.error_rate:>11.2f}% "
            f"{stats.average_response_ms:>10.2f} "
            f"{warning:>10}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze endpoint counts, error rates, and average latency.")
    parser.add_argument("log_file", type=Path, help="Path to the access log file.")
    args = parser.parse_args()

    try:
        stats_by_endpoint = analyze_log(args.log_file)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 1

    print_report(stats_by_endpoint)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
