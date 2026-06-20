#!/usr/bin/env python3
"""Print the endpoints with the highest HTTP error rates.

Expected input format, one request per line:
    200 /health
    500 /api/users

Malformed lines are skipped. Any status code from 500 through 599 is counted
as an error.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path


def calculate_error_rates(lines: list[str]) -> list[tuple[str, float]]:
    """Return (endpoint, error percentage) pairs sorted from high to low."""
    totals: dict[str, int] = defaultdict(int)
    errors: dict[str, int] = defaultdict(int)

    for line in lines:
        parts = line.split()
        if len(parts) != 2:
            continue

        status_text, endpoint = parts
        try:
            status = int(status_text)
        except ValueError:
            continue

        if not 100 <= status <= 599 or not endpoint.startswith("/"):
            continue

        totals[endpoint] += 1
        if 500 <= status <= 599:
            errors[endpoint] += 1

    return sorted(
        ((endpoint, errors[endpoint] / total * 100) for endpoint, total in totals.items()),
        key=lambda item: (-item[1], item[0]),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Show endpoints with the highest 5xx error rates.")
    parser.add_argument("log_file", type=Path, help="Log file containing '<status> <endpoint>' lines.")
    parser.add_argument("-n", "--count", type=int, default=3, help="Number of endpoints to show (default: 3).")
    args = parser.parse_args()

    if args.count < 1:
        parser.error("--count must be at least 1")

    try:
        lines = args.log_file.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        parser.error(str(exc))

    results = calculate_error_rates(lines)
    if not results:
        print("No valid log entries found.")
        return 0

    for endpoint, error_rate in results[: args.count]:
        print(f"{endpoint:<30} {error_rate:6.1f}%")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
