#!/usr/bin/env python3
"""
Simple service health check with threshold-based alerting.

Examples:
  python service_health_check.py https://example.com/health
  python service_health_check.py https://api.example.com/healthz --max-ms 250 --expected-status 204
  python service_health_check.py https://example.com/health --required-text healthy
"""

from __future__ import annotations

import argparse
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check a service health endpoint and alert on thresholds.")
    parser.add_argument("url", help="Health check URL, for example https://example.com/health")
    parser.add_argument("--max-ms", type=float, default=1000.0, help="Alert above this response time. Default: 1000")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds. Default: 5")
    parser.add_argument("--expected-status", type=int, default=200, help="Expected HTTP status. Default: 200")
    parser.add_argument("--required-text", default="", help="Optional text that must appear in the response body.")
    parser.add_argument("--user-agent", default="service-health-check/1.0", help="HTTP User-Agent header.")
    return parser


def fetch(url: str, timeout: float, user_agent: str) -> tuple[int, bytes, float]:
    request = Request(url, headers={"User-Agent": user_agent})
    started = time.perf_counter()
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read()
            status = response.getcode()
    except HTTPError as exc:
        body = exc.read()
        status = exc.code
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return status, body, elapsed_ms


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        status, body, elapsed_ms = fetch(args.url, args.timeout, args.user_agent)
    except TimeoutError:
        print(f"ALERT: {args.url} timed out after {args.timeout:g}s", file=sys.stderr)
        return 1
    except URLError as exc:
        print(f"ALERT: {args.url} request failed: {exc.reason}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"ALERT: {args.url} request failed: {exc}", file=sys.stderr)
        return 1

    alerts: list[str] = []

    if status != args.expected_status:
        alerts.append(f"status={status} expected={args.expected_status}")

    if elapsed_ms > args.max_ms:
        alerts.append(f"response_ms={elapsed_ms:.0f} threshold_ms={args.max_ms:.0f}")

    if args.required_text:
        body_text = body.decode("utf-8", errors="replace")
        if args.required_text not in body_text:
            alerts.append(f"required_text_not_found={args.required_text!r}")

    if alerts:
        print(f"ALERT: {args.url} unhealthy: {', '.join(alerts)}", file=sys.stderr)
        return 1

    print(f"OK: {args.url} status={status} response_ms={elapsed_ms:.0f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
