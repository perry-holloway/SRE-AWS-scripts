#!/usr/bin/env python3
"""
Check whether an SLO was breached during a specific time window.

The script supports CSV, JSON arrays, JSON lines, or JSON objects containing
records under common keys like "data", "records", "items", or "results".

Preferred input shape:
  timestamp,good_requests,total_requests
  2026-06-18T12:00:00Z,998,1000
  2026-06-18T12:01:00Z,997,1000

Examples:
  python slo_breach_checker.py sli.csv --start 2026-06-18T12:00:00Z --end 2026-06-18T13:00:00Z --slo 99.9

  python slo_breach_checker.py sli.json --timestamp-field ts --good-field successes --total-field requests \
    --start 2026-06-18T12:00:00Z --end 2026-06-18T13:00:00Z --slo 99.5

  python slo_breach_checker.py sli.csv --total-field total --bad-field errors \
    --start 2026-06-18T12:00:00Z --end 2026-06-18T13:00:00Z --slo 99.9
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


RECORD_KEYS = ("data", "records", "items", "results", "metrics")
GOOD_FIELD_CANDIDATES = ("good_requests", "good", "successes", "success_count", "successful_requests")
TOTAL_FIELD_CANDIDATES = ("total_requests", "total", "requests", "request_count", "count")
BAD_FIELD_CANDIDATES = ("bad_requests", "bad", "errors", "error_count", "failed_requests", "failures")


def parse_timestamp(value: Any) -> datetime:
    if value is None:
        raise ValueError("missing timestamp")

    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def load_json_records(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        records = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON on line {line_number}: {exc}") from exc
            if isinstance(item, dict):
                records.append(item)
        return records

    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]

    if isinstance(parsed, dict):
        for key in RECORD_KEYS:
            value = parsed.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        return [parsed]

    raise ValueError("JSON must be an object, array of objects, or JSON lines.")


def load_csv_records(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def load_records(path: Path, file_format: str) -> list[dict[str, Any]]:
    chosen_format = file_format
    if chosen_format == "auto":
        suffix = path.suffix.lower()
        if suffix == ".csv":
            chosen_format = "csv"
        elif suffix in {".json", ".jsonl", ".ndjson"}:
            chosen_format = "json"
        else:
            raise ValueError("could not infer format; pass --format csv or --format json")

    if chosen_format == "csv":
        return load_csv_records(path)
    if chosen_format == "json":
        return load_json_records(path)

    raise ValueError(f"unsupported format: {file_format}")


def first_existing_field(records: list[dict[str, Any]], candidates: tuple[str, ...]) -> str | None:
    available = set()
    for record in records[:50]:
        available.update(record.keys())
    for candidate in candidates:
        if candidate in available:
            return candidate
    return None


def numeric_value(record: dict[str, Any], field: str) -> float:
    value = record.get(field)
    if value in (None, ""):
        raise ValueError(f"missing field {field!r}")
    return float(value)


def filter_window(
    records: list[dict[str, Any]],
    timestamp_field: str,
    start: datetime,
    end: datetime,
) -> tuple[list[dict[str, Any]], int]:
    matching = []
    skipped = 0

    for record in records:
        try:
            timestamp = parse_timestamp(record.get(timestamp_field))
        except (TypeError, ValueError):
            skipped += 1
            continue

        if start <= timestamp < end:
            matching.append(record)

    return matching, skipped


def calculate_event_sli(
    records: list[dict[str, Any]],
    good_field: str | None,
    total_field: str,
    bad_field: str | None,
) -> tuple[float, float, int]:
    good_events = 0.0
    total_events = 0.0
    skipped = 0

    for record in records:
        try:
            total = numeric_value(record, total_field)
            if good_field:
                good = numeric_value(record, good_field)
            elif bad_field:
                good = total - numeric_value(record, bad_field)
            else:
                raise ValueError("either good_field or bad_field is required")
        except ValueError:
            skipped += 1
            continue

        if total < 0 or good < 0 or good > total:
            skipped += 1
            continue

        good_events += good
        total_events += total

    if total_events == 0:
        raise ValueError("no valid SLI events found in the selected time window")

    return good_events, total_events, skipped


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Calculate whether an SLO was breached in a time window.")
    parser.add_argument("sli_file", type=Path, help="Input SLI file: .csv, .json, .jsonl, or .ndjson")
    parser.add_argument("--start", required=True, help="Window start timestamp, inclusive, ISO-8601.")
    parser.add_argument("--end", required=True, help="Window end timestamp, exclusive, ISO-8601.")
    parser.add_argument("--slo", type=float, required=True, help="SLO target percentage, for example 99.9")
    parser.add_argument("--format", choices=("auto", "csv", "json"), default="auto", help="Input format.")
    parser.add_argument("--timestamp-field", default="timestamp", help="Timestamp field name. Default: timestamp")
    parser.add_argument("--good-field", help="Field containing good/successful event counts.")
    parser.add_argument("--total-field", help="Field containing total event counts.")
    parser.add_argument("--bad-field", help="Field containing bad/error event counts, used if --good-field is absent.")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        start = parse_timestamp(args.start)
        end = parse_timestamp(args.end)
        if start >= end:
            raise ValueError("--start must be before --end")

        records = load_records(args.sli_file, args.format)
        window_records, timestamp_skips = filter_window(records, args.timestamp_field, start, end)

        total_field = args.total_field or first_existing_field(records, TOTAL_FIELD_CANDIDATES)
        good_field = args.good_field or first_existing_field(records, GOOD_FIELD_CANDIDATES)
        bad_field = args.bad_field or first_existing_field(records, BAD_FIELD_CANDIDATES)
        if not total_field:
            raise ValueError("could not find total field; pass --total-field")
        if not good_field and not bad_field:
            raise ValueError("could not find good or bad field; pass --good-field or --bad-field")

        good_events, total_events, value_skips = calculate_event_sli(
            window_records,
            good_field=good_field,
            total_field=total_field,
            bad_field=None if good_field else bad_field,
        )
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    achieved_sli = (good_events / total_events) * 100.0
    bad_events = total_events - good_events
    allowed_bad_events = total_events * ((100.0 - args.slo) / 100.0)
    breached = achieved_sli < args.slo

    print("SLO Window Report")
    print("=================")
    print(f"File:                 {args.sli_file}")
    print(f"Window start:         {start.isoformat()}")
    print(f"Window end:           {end.isoformat()}")
    print(f"Records in window:    {len(window_records):,}")
    print(f"Records skipped:      {timestamp_skips + value_skips:,}")
    print(f"Total events:         {total_events:,.0f}")
    print(f"Good events:          {good_events:,.0f}")
    print(f"Bad events:           {bad_events:,.0f}")
    print(f"SLO target:           {args.slo:.4f}%")
    print(f"Achieved SLI:         {achieved_sli:.4f}%")
    print(f"Allowed bad events:   {allowed_bad_events:,.2f}")
    print(f"Error budget used:    {(bad_events / allowed_bad_events * 100.0) if allowed_bad_events else 0.0:.2f}%")
    print(f"SLO breached:         {'YES' if breached else 'NO'}")

    return 1 if breached else 0


if __name__ == "__main__":
    raise SystemExit(main())
