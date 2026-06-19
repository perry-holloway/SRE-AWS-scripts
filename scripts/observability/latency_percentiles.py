#!/usr/bin/env python3
"""
Calculate latency percentiles from JSON, JSONL, or CSV metrics data.

Examples:
  python latency_percentiles.py metrics.csv --field latency_ms
  python latency_percentiles.py metrics.json --field duration --unit s
  python latency_percentiles.py metrics.jsonl --field response_time_ms --percentiles 90 95 99

Supported input:
  - CSV with a header row
  - JSON array of objects: [{"latency_ms": 123}, ...]
  - JSON object containing a list under "metrics", "data", "records", "items", or "results"
  - JSON lines / NDJSON, one object per line
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path
from typing import Any, Iterable


COMMON_LATENCY_FIELDS = (
    "latency_ms",
    "duration_ms",
    "response_time_ms",
    "request_time_ms",
    "elapsed_ms",
    "latency",
    "duration",
    "response_time",
    "request_time",
    "elapsed",
)


def get_by_path(data: Any, field_path: str) -> Any:
    current = data
    for part in field_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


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
                raise ValueError(f"Invalid JSON on line {line_number}: {exc}") from exc
            if isinstance(item, dict):
                records.append(item)
        return records

    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]

    if isinstance(parsed, dict):
        for key in ("metrics", "data", "records", "items", "results"):
            value = parsed.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        return [parsed]

    raise ValueError("JSON input must be an object, an array of objects, or JSON lines.")


def load_csv_records(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def load_records(path: Path, input_format: str) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    chosen_format = input_format
    if chosen_format == "auto":
        if suffix == ".csv":
            chosen_format = "csv"
        elif suffix in {".json", ".jsonl", ".ndjson"}:
            chosen_format = "json"
        else:
            raise ValueError("Could not infer input format. Use --format csv or --format json.")

    if chosen_format == "csv":
        return load_csv_records(path)
    if chosen_format == "json":
        return load_json_records(path)

    raise ValueError(f"Unsupported input format: {input_format}")


def detect_latency_field(records: list[dict[str, Any]]) -> str | None:
    if not records:
        return None
    available = set().union(*(record.keys() for record in records[:50]))
    for field in COMMON_LATENCY_FIELDS:
        if field in available:
            return field
    return None


def convert_to_ms(value: float, unit: str) -> float:
    if unit == "ms":
        return value
    if unit == "s":
        return value * 1000.0
    if unit == "us":
        return value / 1000.0
    if unit == "auto":
        return value * 1000.0 if value < 120 else value
    raise ValueError(f"Unsupported latency unit: {unit}")


def extract_latencies(records: Iterable[dict[str, Any]], field: str, unit: str) -> tuple[list[float], int]:
    latencies = []
    skipped = 0

    for record in records:
        raw_value = get_by_path(record, field)
        try:
            value = float(raw_value)
        except (TypeError, ValueError):
            skipped += 1
            continue
        if math.isnan(value) or math.isinf(value) or value < 0:
            skipped += 1
            continue
        latencies.append(convert_to_ms(value, unit))

    return latencies, skipped


def percentile(sorted_values: list[float], percentile_value: float) -> float:
    if not sorted_values:
        raise ValueError("Cannot calculate percentiles without values.")
    if percentile_value < 0 or percentile_value > 100:
        raise ValueError(f"Percentile must be between 0 and 100: {percentile_value}")
    if len(sorted_values) == 1:
        return sorted_values[0]

    rank = (percentile_value / 100.0) * (len(sorted_values) - 1)
    lower_index = math.floor(rank)
    upper_index = math.ceil(rank)
    if lower_index == upper_index:
        return sorted_values[int(rank)]

    lower_value = sorted_values[lower_index]
    upper_value = sorted_values[upper_index]
    weight = rank - lower_index
    return lower_value + (upper_value - lower_value) * weight


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Calculate p95/p99 latency from JSON or CSV metrics data.")
    parser.add_argument("metrics_file", type=Path, help="Path to .json, .jsonl, .ndjson, or .csv metrics data.")
    parser.add_argument(
        "--field",
        help="Latency field name. Supports dotted paths for JSON, e.g. request.latency_ms.",
    )
    parser.add_argument(
        "--format",
        choices=("auto", "json", "csv"),
        default="auto",
        help="Input format. Default: auto from file extension.",
    )
    parser.add_argument(
        "--unit",
        choices=("auto", "ms", "s", "us"),
        default="ms",
        help="Latency unit for input values. Default: ms.",
    )
    parser.add_argument(
        "--percentiles",
        nargs="+",
        type=float,
        default=[50, 95, 99],
        help="Percentiles to calculate. Default: 50 95 99.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        records = load_records(args.metrics_file, args.format)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    field = args.field or detect_latency_field(records)
    if not field:
        print("ERROR: Could not detect a latency field. Pass one with --field.", file=sys.stderr)
        return 2

    try:
        latencies, skipped = extract_latencies(records, field, args.unit)
        sorted_latencies = sorted(latencies)
        results = {p: percentile(sorted_latencies, p) for p in args.percentiles}
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not latencies:
        print(f"ERROR: No valid latency values found in field {field!r}.", file=sys.stderr)
        return 1

    print("Latency Percentiles")
    print("===================")
    print(f"File:             {args.metrics_file}")
    print(f"Field:            {field}")
    print(f"Values used:      {len(latencies):,}")
    print(f"Rows skipped:     {skipped:,}")
    print(f"Min:              {min(latencies):.2f} ms")
    print(f"Max:              {max(latencies):.2f} ms")
    print(f"Average:          {sum(latencies) / len(latencies):.2f} ms")
    for p in args.percentiles:
        label = f"p{p:g}"
        print(f"{label:<17} {results[p]:.2f} ms")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
