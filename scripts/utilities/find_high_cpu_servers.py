#!/usr/bin/env python3
"""
Find hostnames of servers where CPU saturation exceeds 80%.

The function recursively walks a nested JSON payload and looks for server-like
objects that contain:
  - a hostname field, such as hostname, host, name, or server_name
  - a CPU saturation value, such as cpu.saturation, cpu_saturation, or cpu_percent

Usage:
  python find_high_cpu_servers.py servers.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


HOSTNAME_KEYS = ("hostname", "host", "name", "server_name")
CPU_KEYS = ("cpu_saturation", "cpu_percent", "cpu_usage", "cpu")


def find_high_cpu_servers(payload: Any, threshold: float = 80.0) -> list[str]:
    """
    Return hostnames for all servers where CPU saturation is greater than threshold.
    """
    matches: list[str] = []

    def extract_hostname(obj: dict[str, Any]) -> str | None:
        for key in HOSTNAME_KEYS:
            value = obj.get(key)
            if isinstance(value, str) and value:
                return value
        return None

    def extract_cpu_saturation(obj: dict[str, Any]) -> float | None:
        for key in CPU_KEYS:
            value = obj.get(key)

            if isinstance(value, (int, float)):
                return float(value)

            if isinstance(value, dict):
                for nested_key in ("saturation", "percent", "usage"):
                    nested_value = value.get(nested_key)
                    if isinstance(nested_value, (int, float)):
                        return float(nested_value)

        return None

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            hostname = extract_hostname(node)
            cpu_saturation = extract_cpu_saturation(node)

            if hostname and cpu_saturation is not None and cpu_saturation > threshold:
                matches.append(hostname)

            for value in node.values():
                walk(value)

        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(payload)
    return matches


def main() -> int:
    parser = argparse.ArgumentParser(description="Find servers with CPU saturation above a threshold.")
    parser.add_argument("json_file", type=Path, help="Path to nested JSON payload.")
    parser.add_argument("--threshold", type=float, default=80.0, help="CPU threshold. Default: 80.")
    args = parser.parse_args()

    with args.json_file.open("r", encoding="utf-8") as f:
        payload = json.load(f)

    hostnames = find_high_cpu_servers(payload, args.threshold)

    for hostname in hostnames:
        print(hostname)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
