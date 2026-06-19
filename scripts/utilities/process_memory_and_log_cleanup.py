#!/usr/bin/env python3
"""
Two common scripting tasks:

1. Calculate total memory used by a process from its memory footprint.
2. Simulate finding log files older than 30 days, with an optional delete mode.

Examples:
  python process_memory_and_log_cleanup.py memory --rss-mb 120 --shared-mb 20
  python process_memory_and_log_cleanup.py cleanup /var/log/myapp --days 30
  python process_memory_and_log_cleanup.py cleanup ./logs --days 30 --delete
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta
from pathlib import Path


def calculate_process_memory(rss_mb: float, shared_mb: float = 0.0) -> float:
    """
    Calculate estimated private memory used by a process.

    rss_mb:
        Resident Set Size, or total physical memory currently used by the process.

    shared_mb:
        Memory shared with other processes, such as shared libraries.

    Private memory is often a better estimate of memory uniquely used by
    the process:

        private_memory = rss_mb - shared_mb
    """
    if rss_mb < 0 or shared_mb < 0:
        raise ValueError("memory values cannot be negative")
    if shared_mb > rss_mb:
        raise ValueError("shared memory cannot be greater than RSS memory")

    return rss_mb - shared_mb


def find_old_log_files(directory: Path, days: int) -> list[Path]:
    """
    Return .log files under directory that were last modified more than
    `days` days ago.
    """
    cutoff = datetime.now() - timedelta(days=days)
    old_logs = []

    for path in directory.rglob("*.log"):
        if not path.is_file():
            continue

        modified_at = datetime.fromtimestamp(path.stat().st_mtime)
        if modified_at < cutoff:
            old_logs.append(path)

    return old_logs


def run_memory_command(args: argparse.Namespace) -> int:
    private_memory_mb = calculate_process_memory(args.rss_mb, args.shared_mb)

    print("Process Memory")
    print("--------------")
    print(f"RSS memory:      {args.rss_mb:.2f} MB")
    print(f"Shared memory:   {args.shared_mb:.2f} MB")
    print(f"Private memory:  {private_memory_mb:.2f} MB")
    return 0


def run_cleanup_command(args: argparse.Namespace) -> int:
    if not args.directory.exists():
        print(f"ERROR: directory does not exist: {args.directory}")
        return 1

    old_logs = find_old_log_files(args.directory, args.days)

    if not old_logs:
        print(f"No .log files older than {args.days} days found under {args.directory}")
        return 0

    action = "Deleting" if args.delete else "Would delete"
    print(f"{action} {len(old_logs)} .log file(s) older than {args.days} days:")

    for path in old_logs:
        modified_at = datetime.fromtimestamp(path.stat().st_mtime)
        print(f"  {path}  modified={modified_at.isoformat(timespec='seconds')}")

        if args.delete:
            path.unlink()

    if not args.delete:
        print()
        print("Dry run only. Re-run with --delete to actually remove these files.")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Calculate process memory or clean up old log files.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    memory_parser = subparsers.add_parser("memory", help="Calculate estimated private process memory.")
    memory_parser.add_argument("--rss-mb", type=float, required=True, help="Resident Set Size in MB.")
    memory_parser.add_argument("--shared-mb", type=float, default=0.0, help="Shared memory in MB. Default: 0.")
    memory_parser.set_defaults(func=run_memory_command)

    cleanup_parser = subparsers.add_parser("cleanup", help="Find old .log files and optionally delete them.")
    cleanup_parser.add_argument("directory", type=Path, help="Directory to search recursively.")
    cleanup_parser.add_argument("--days", type=int, default=30, help="Delete logs older than this many days. Default: 30.")
    cleanup_parser.add_argument("--delete", action="store_true", help="Actually delete files. Without this, dry-run only.")
    cleanup_parser.set_defaults(func=run_cleanup_command)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
