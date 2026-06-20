#!/usr/bin/env python3
"""Evaluate an error-rate alert over a sliding time window.

Expected input, ordered by timestamp:
    2026-06-19T10:00:00Z success
    2026-06-19T10:00:04Z failure

The script prints a message whenever the alert enters or leaves the firing
state. Malformed lines are skipped with a warning.
"""

from __future__ import annotations

import argparse
import sys
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path


@dataclass
class Event:
    timestamp: datetime
    failed: bool


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO 8601 timestamp and require timezone information."""
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return timestamp.astimezone(timezone.utc)


def load_events(path: Path) -> list[Event]:
    events: list[Event] = []

    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        parts = line.split()
        if len(parts) != 2 or parts[1].lower() not in {"success", "failure"}:
            print(f"Warning: skipping malformed line {line_number}: {line}", file=sys.stderr)
            continue

        try:
            timestamp = parse_timestamp(parts[0])
        except ValueError as exc:
            print(f"Warning: skipping line {line_number}: {exc}", file=sys.stderr)
            continue

        events.append(Event(timestamp, parts[1].lower() == "failure"))

    events.sort(key=lambda event: event.timestamp)
    return events


def evaluate_alerts(
    events: list[Event],
    window: timedelta,
    minimum_requests: int,
    error_threshold: float,
) -> None:
    recent: deque[Event] = deque()
    failure_count = 0
    alert_firing = False

    for event in events:
        recent.append(event)
        failure_count += event.failed

        window_start = event.timestamp - window
        while recent and recent[0].timestamp < window_start:
            expired = recent.popleft()
            failure_count -= expired.failed

        request_count = len(recent)
        error_rate = failure_count / request_count
        should_fire = request_count >= minimum_requests and error_rate > error_threshold

        if should_fire and not alert_firing:
            print(
                f"ALERT {event.timestamp.isoformat()} "
                f"requests={request_count} failures={failure_count} "
                f"error_rate={error_rate:.1%}"
            )
        elif alert_firing and not should_fire:
            print(
                f"RECOVERED {event.timestamp.isoformat()} "
                f"requests={request_count} failures={failure_count} "
                f"error_rate={error_rate:.1%}"
            )

        alert_firing = should_fire


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate a sliding-window error-rate alert.")
    parser.add_argument("event_file", type=Path, help="File containing timestamped request results.")
    parser.add_argument("--window-minutes", type=float, default=5, help="Window size (default: 5).")
    parser.add_argument("--minimum-requests", type=int, default=20, help="Minimum traffic (default: 20).")
    parser.add_argument("--error-threshold", type=float, default=0.10, help="Error fraction (default: 0.10).")
    args = parser.parse_args()

    if args.window_minutes <= 0:
        parser.error("--window-minutes must be greater than 0")
    if args.minimum_requests < 1:
        parser.error("--minimum-requests must be at least 1")
    if not 0 <= args.error_threshold <= 1:
        parser.error("--error-threshold must be between 0 and 1")

    try:
        events = load_events(args.event_file)
    except OSError as exc:
        parser.error(str(exc))

    if not events:
        parser.error("no valid events found")

    evaluate_alerts(
        events,
        timedelta(minutes=args.window_minutes),
        args.minimum_requests,
        args.error_threshold,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
