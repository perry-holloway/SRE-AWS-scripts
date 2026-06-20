#!/usr/bin/env python3
"""Retry an unreliable HTTP request with exponential backoff and jitter.

Example:
    python scripts/reliability/retry_with_backoff.py https://example.com/health
    python scripts/reliability/retry_with_backoff.py https://example.com/health --attempts 4 --initial-delay 0.5
"""

from __future__ import annotations

import argparse
import random
import socket
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import TypeVar


T = TypeVar("T")
TEMPORARY_HTTP_CODES = {408, 425, 429, 500, 502, 503, 504}


class TemporaryFailure(Exception):
    """An error that may succeed if retried."""


class PermanentFailure(Exception):
    """An error that should not be retried."""


def retry(
    operation: Callable[[], T],
    max_attempts: int = 4,
    initial_delay: float = 1.0,
    max_delay: float = 30.0,
    jitter: float = 0.25,
) -> T:
    """Run an operation, retrying only TemporaryFailure exceptions."""
    if max_attempts < 1:
        raise ValueError("max_attempts must be at least 1")

    for attempt in range(1, max_attempts + 1):
        try:
            return operation()
        except PermanentFailure:
            raise
        except TemporaryFailure as exc:
            if attempt == max_attempts:
                raise TemporaryFailure(
                    f"operation failed after {max_attempts} attempts: {exc}"
                ) from exc

            base_delay = min(initial_delay * (2 ** (attempt - 1)), max_delay)
            delay = base_delay + random.uniform(0, base_delay * jitter)
            print(f"Attempt {attempt} failed: {exc}. Retrying in {delay:.2f}s...")
            time.sleep(delay)

    raise AssertionError("unreachable")


def fetch_url(url: str, timeout: float) -> int:
    """Fetch a URL and return its HTTP status code."""
    request = urllib.request.Request(url, headers={"User-Agent": "sre-retry-demo/1.0"})

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        if exc.code in TEMPORARY_HTTP_CODES:
            raise TemporaryFailure(f"HTTP {exc.code}") from exc
        raise PermanentFailure(f"HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        reason = getattr(exc, "reason", exc)
        raise TemporaryFailure(str(reason)) from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch a URL with exponential-backoff retries.")
    parser.add_argument("url", help="URL to request.")
    parser.add_argument("--attempts", type=int, default=4, help="Maximum attempts (default: 4).")
    parser.add_argument("--initial-delay", type=float, default=1.0, help="Initial delay in seconds (default: 1).")
    parser.add_argument("--max-delay", type=float, default=30.0, help="Maximum delay in seconds (default: 30).")
    parser.add_argument("--jitter", type=float, default=0.25, help="Random delay fraction (default: 0.25).")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds (default: 5).")
    args = parser.parse_args()

    if args.attempts < 1:
        parser.error("--attempts must be at least 1")
    if args.initial_delay < 0 or args.max_delay < 0 or args.jitter < 0:
        parser.error("delay and jitter values cannot be negative")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")

    try:
        status = retry(
            lambda: fetch_url(args.url, args.timeout),
            max_attempts=args.attempts,
            initial_delay=args.initial_delay,
            max_delay=args.max_delay,
            jitter=args.jitter,
        )
    except (TemporaryFailure, PermanentFailure) as exc:
        print(f"FAILED: {exc}")
        return 1

    print(f"SUCCESS: HTTP {status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
