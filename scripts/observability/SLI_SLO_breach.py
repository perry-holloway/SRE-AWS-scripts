#!/usr/bin/env python3

import argparse
import csv
from datetime import datetime, timezone


def parse_timestamp(value):
    """
    Parses timestamps like:
    2026-06-18T12:00:00Z
    """
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    dt = datetime.fromisoformat(value)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt.astimezone(timezone.utc)


def check_slo_breach(file_path, start_time, end_time, slo_target):
    start = parse_timestamp(start_time)
    end = parse_timestamp(end_time)

    total_events = 0
    good_events = 0

    with open(file_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)

        for row in reader:
            timestamp = parse_timestamp(row["timestamp"])

            if start <= timestamp < end:
                good_events += int(row["good_events"])
                total_events += int(row["total_events"])

    if total_events == 0:
        print("No SLI data found in the selected time window.")
        return False

    achieved_sli = (good_events / total_events) * 100
    bad_events = total_events - good_events
    allowed_bad_events = total_events * ((100 - slo_target) / 100)

    breached = achieved_sli < slo_target

    print("SLO Report")
    print("----------")
    print(f"Total events:       {total_events}")
    print(f"Good events:        {good_events}")
    print(f"Bad events:         {bad_events}")
    print(f"SLO target:         {slo_target:.2f}%")
    print(f"Achieved SLI:       {achieved_sli:.2f}%")
    print(f"Allowed bad events: {allowed_bad_events:.2f}")
    print(f"SLO breached:       {'YES' if breached else 'NO'}")

    return breached


def main():
    parser = argparse.ArgumentParser(
        description="Check whether an SLO was breached during a time window."
    )

    parser.add_argument("file", help="CSV file containing SLI data")
    parser.add_argument("--start", required=True, help="Start time, e.g. 2026-06-18T12:00:00Z")
    parser.add_argument("--end", required=True, help="End time, e.g. 2026-06-18T13:00:00Z")
    parser.add_argument("--slo", required=True, type=float, help="SLO target percentage, e.g. 99.9")

    args = parser.parse_args()

    breached = check_slo_breach(
        file_path=args.file,
        start_time=args.start,
        end_time=args.end,
        slo_target=args.slo
    )

    exit(1 if breached else 0)


if __name__ == "__main__":
    main()