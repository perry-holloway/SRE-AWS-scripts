#!/usr/bin/env python3
"""
Analyze web/server logs for error rates, top client IPs, and slow requests.

Examples:
  python log_analyzer.py access.log
  python log_analyzer.py app.log --top 20 --slow 15 --slow-threshold-ms 750
  python log_analyzer.py nginx.log --duration-unit s

Supported input:
  - JSON lines with fields like ip, client_ip, status, duration_ms, latency, path
  - Common/combined access logs:
      203.0.113.8 - - [18/Jun/2026:12:00:00 -0500] "GET /api HTTP/1.1" 200 1234
  - Generic logs containing IPs, status=500, duration=123ms, request_time=0.123, etc.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
COMMON_LOG_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3}|-)\s+(?P<size>\S+)(?P<rest>.*)$'
)
STATUS_RE = re.compile(r"\b(?:status|status_code|code|http_status)[=:]\s*(?P<status>\d{3})\b", re.I)
REQUEST_RE = re.compile(r'"(?P<request>(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+[^"]+)"')
KEYED_DURATION_RE = re.compile(
    r"\b(?P<key>duration|duration_ms|elapsed|elapsed_ms|latency|latency_ms|"
    r"request_time|response_time|response_time_ms|time|time_ms|took|took_ms)"
    r"[=:]\s*(?P<value>\d+(?:\.\d+)?)(?P<unit>ms|msec|s|sec|us|usec)?\b",
    re.I,
)
TRAILING_DURATION_RE = re.compile(r"\s(?P<value>\d+(?:\.\d+)?)(?P<unit>ms|msec|s|sec|us|usec)?\s*$", re.I)


IP_KEYS = ("ip", "client_ip", "remote_addr", "remote_ip", "source_ip", "src_ip", "host")
STATUS_KEYS = ("status", "status_code", "http_status", "code")
REQUEST_KEYS = ("request", "request_line", "message", "path", "url", "uri")
DURATION_KEYS = (
    "duration_ms",
    "elapsed_ms",
    "latency_ms",
    "response_time_ms",
    "time_ms",
    "took_ms",
    "duration",
    "elapsed",
    "latency",
    "response_time",
    "request_time",
    "time",
    "took",
)


@dataclass
class LogEntry:
    line_number: int
    raw: str
    ip: str | None = None
    status: int | None = None
    duration_ms: float | None = None
    request: str | None = None


def first_present(data: dict[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return None


def to_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def convert_duration_to_ms(value: Any, unit: str | None, key: str | None, default_unit: str) -> float | None:
    try:
        amount = float(value)
    except (TypeError, ValueError):
        return None

    chosen_unit = (unit or "").lower()
    key_lower = (key or "").lower()

    if chosen_unit in {"ms", "msec"} or key_lower.endswith("_ms"):
        return amount
    if chosen_unit in {"us", "usec"}:
        return amount / 1000.0
    if chosen_unit in {"s", "sec"}:
        return amount * 1000.0

    if default_unit == "ms":
        return amount
    if default_unit == "s":
        return amount * 1000.0
    if default_unit == "us":
        return amount / 1000.0

    # Auto mode: nginx/app request_time is commonly seconds when unlabelled.
    # Larger bare values are more often already milliseconds.
    return amount * 1000.0 if amount < 120 else amount


def parse_json_line(line: str, line_number: int, duration_unit: str) -> LogEntry | None:
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None

    if not isinstance(data, dict):
        return None

    ip_value = first_present(data, IP_KEYS)
    status_value = first_present(data, STATUS_KEYS)
    request_value = first_present(data, REQUEST_KEYS)

    duration_ms = None
    duration_key = None
    duration_value = None
    for key in DURATION_KEYS:
        if key in data and data[key] not in (None, ""):
            duration_key = key
            duration_value = data[key]
            break
    if duration_value is not None:
        duration_ms = convert_duration_to_ms(duration_value, None, duration_key, duration_unit)

    return LogEntry(
        line_number=line_number,
        raw=line,
        ip=str(ip_value) if ip_value is not None else None,
        status=to_int(status_value),
        duration_ms=duration_ms,
        request=str(request_value) if request_value is not None else None,
    )


def parse_text_line(line: str, line_number: int, duration_unit: str) -> LogEntry:
    entry = LogEntry(line_number=line_number, raw=line)

    common = COMMON_LOG_RE.match(line)
    if common:
        entry.ip = common.group("ip")
        entry.request = common.group("request")
        entry.status = to_int(common.group("status"))
        entry.duration_ms = extract_duration_ms(common.group("rest"), duration_unit)
        return entry

    ip_match = IP_RE.search(line)
    if ip_match:
        entry.ip = ip_match.group(0)

    status_match = STATUS_RE.search(line)
    if status_match:
        entry.status = to_int(status_match.group("status"))
    else:
        request_match = REQUEST_RE.search(line)
        if request_match:
            after_request = line[request_match.end() :]
            status_after_request = re.search(r"\b(?P<status>\d{3})\b", after_request)
            if status_after_request:
                entry.status = to_int(status_after_request.group("status"))

    request_match = REQUEST_RE.search(line)
    if request_match:
        entry.request = request_match.group("request")

    entry.duration_ms = extract_duration_ms(line, duration_unit)
    return entry


def extract_duration_ms(text: str, duration_unit: str) -> float | None:
    matches = list(KEYED_DURATION_RE.finditer(text))
    if matches:
        match = matches[-1]
        return convert_duration_to_ms(
            match.group("value"),
            match.group("unit"),
            match.group("key"),
            duration_unit,
        )

    trailing = TRAILING_DURATION_RE.search(text)
    if trailing:
        return convert_duration_to_ms(trailing.group("value"), trailing.group("unit"), None, duration_unit)

    return None


def parse_line(line: str, line_number: int, duration_unit: str) -> LogEntry:
    stripped = line.rstrip("\n")
    return parse_json_line(stripped, line_number, duration_unit) or parse_text_line(
        stripped, line_number, duration_unit
    )


def percent(part: int, whole: int) -> float:
    return (part / whole * 100.0) if whole else 0.0


def print_report(
    entries: list[LogEntry],
    top_n: int,
    slow_n: int,
    error_status: int,
    slow_threshold_ms: float | None,
) -> None:
    total_lines = len(entries)
    status_entries = [entry for entry in entries if entry.status is not None]
    error_entries = [entry for entry in status_entries if entry.status >= error_status]
    client_ips = Counter(entry.ip for entry in entries if entry.ip)
    status_counts = Counter(entry.status for entry in status_entries)

    slow_entries = [entry for entry in entries if entry.duration_ms is not None]
    if slow_threshold_ms is not None:
        slow_entries = [entry for entry in slow_entries if entry.duration_ms >= slow_threshold_ms]
    slow_entries.sort(key=lambda entry: entry.duration_ms or 0.0, reverse=True)

    print("Log Analysis Report")
    print("=" * 19)
    print(f"Lines parsed:          {total_lines:,}")
    print(f"Lines with status:     {len(status_entries):,}")
    print(f"Error status cutoff:   >= {error_status}")
    print(f"Errors:                {len(error_entries):,}")
    print(f"Error rate:            {percent(len(error_entries), len(status_entries)):.2f}%")
    print()

    if status_counts:
        print("Status Codes")
        print("-" * 12)
        for status, count in sorted(status_counts.items()):
            print(f"{status}: {count:,} ({percent(count, len(status_entries)):.2f}%)")
        print()

    title = f"Top {top_n} IPs"
    print(title)
    print("-" * len(title))
    if client_ips:
        for ip, count in client_ips.most_common(top_n):
            print(f"{ip:<15} {count:>8,} requests ({percent(count, total_lines):.2f}%)")
    else:
        print("No IP addresses found.")
    print()

    title = f"Slowest {slow_n} Requests"
    print(title)
    print("-" * len(title))
    if slow_entries:
        for entry in slow_entries[:slow_n]:
            status = entry.status if entry.status is not None else "-"
            ip = entry.ip or "-"
            request = entry.request or entry.raw[:120]
            print(f"{entry.duration_ms:>10.2f} ms  status={status}  ip={ip}  line={entry.line_number}")
            print(f"  {request}")
    else:
        detail = f" over {slow_threshold_ms:g} ms" if slow_threshold_ms is not None else ""
        print(f"No request durations found{detail}.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract error rates, top IPs, and slow requests from logs.")
    parser.add_argument("log_file", type=Path, help="Path to the log file to analyze.")
    parser.add_argument("--top", type=int, default=10, help="Number of top IPs to show. Default: 10.")
    parser.add_argument("--slow", type=int, default=10, help="Number of slow requests to show. Default: 10.")
    parser.add_argument(
        "--slow-threshold-ms",
        type=float,
        default=None,
        help="Only include slow requests at or above this duration in milliseconds.",
    )
    parser.add_argument(
        "--error-status",
        type=int,
        default=500,
        help="HTTP status code cutoff counted as an error. Default: 500.",
    )
    parser.add_argument(
        "--duration-unit",
        choices=("auto", "ms", "s", "us"),
        default="auto",
        help="Unit for unlabelled durations. Auto treats values under 120 as seconds, otherwise ms.",
    )
    parser.add_argument(
        "--encoding",
        default="utf-8",
        help="Log file encoding. Default: utf-8.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.top < 1 or args.slow < 1:
        print("--top and --slow must be positive integers.", file=sys.stderr)
        return 2

    if not args.log_file.exists():
        print(f"Log file not found: {args.log_file}", file=sys.stderr)
        return 1

    entries: list[LogEntry] = []
    try:
        with args.log_file.open("r", encoding=args.encoding, errors="replace") as handle:
            for line_number, line in enumerate(handle, start=1):
                if line.strip():
                    entries.append(parse_line(line, line_number, args.duration_unit))
    except OSError as exc:
        print(f"Could not read {args.log_file}: {exc}", file=sys.stderr)
        return 1

    print_report(
        entries=entries,
        top_n=args.top,
        slow_n=args.slow,
        error_status=args.error_status,
        slow_threshold_ms=args.slow_threshold_ms,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
