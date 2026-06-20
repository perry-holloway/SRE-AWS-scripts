#!/usr/bin/env python3
"""Check a list of service URLs concurrently.

Usage:
    python scripts/observability/service_health_checker.py urls.txt
    python scripts/observability/service_health_checker.py urls.txt --timeout 3 --workers 5

The input file should contain one URL per line. Blank lines and lines starting
with # are ignored. The program exits with status 1 if any service is unhealthy.
"""

from __future__ import annotations

import argparse
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path


@dataclass
class HealthResult:
    url: str
    healthy: bool
    status: int | None
    elapsed_ms: float
    error: str = ""


def check_service(url: str, timeout: float) -> HealthResult:
    """Check one URL and return its health information."""
    started = time.perf_counter()
    request = urllib.request.Request(url, headers={"User-Agent": "sre-health-checker/1.0"})

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            healthy = 200 <= status <= 299
            error = "" if healthy else f"HTTP {status}"
    except urllib.error.HTTPError as exc:
        status = exc.code
        healthy = False
        error = f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        status = None
        healthy = False
        error = str(getattr(exc, "reason", exc))

    elapsed_ms = (time.perf_counter() - started) * 1000
    return HealthResult(url, healthy, status, elapsed_ms, error)


def load_urls(path: Path) -> list[str]:
    """Load URLs while ignoring blank lines and comments."""
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="Check service health concurrently.")
    parser.add_argument("url_file", type=Path, help="File containing one URL per line.")
    parser.add_argument("--timeout", type=float, default=5.0, help="Timeout in seconds (default: 5).")
    parser.add_argument("--workers", type=int, default=5, help="Maximum concurrent checks (default: 5).")
    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.workers < 1:
        parser.error("--workers must be at least 1")

    try:
        urls = load_urls(args.url_file)
    except OSError as exc:
        parser.error(str(exc))

    if not urls:
        parser.error("the URL file contains no URLs")

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        results = list(executor.map(lambda url: check_service(url, args.timeout), urls))

    for result in results:
        state = "HEALTHY" if result.healthy else "UNHEALTHY"
        status = str(result.status) if result.status is not None else "N/A"
        details = f" - {result.error}" if result.error else ""
        print(f"{state:<9} status={status:<3} time={result.elapsed_ms:7.1f}ms  {result.url}{details}")

    healthy_count = sum(result.healthy for result in results)
    unhealthy_count = len(results) - healthy_count
    print(f"\nSummary: {healthy_count} healthy, {unhealthy_count} unhealthy")
    return 1 if unhealthy_count else 0


if __name__ == "__main__":
    raise SystemExit(main())
