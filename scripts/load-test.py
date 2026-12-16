#!/usr/bin/env python3
"""Small dependency-free load smoke test for PurplePanther staging stacks."""
import argparse
import concurrent.futures
import statistics
import sys
import time
import urllib.error
import urllib.request

PATHS = ("/readyz", "/api/v1/version")


def worker(url, timeout, stop_at, latencies, errors):
    index = 0
    while time.monotonic() < stop_at:
        path = PATHS[index % len(PATHS)]
        target = url.rstrip("/") + path
        index += 1
        start = time.monotonic()
        try:
            with urllib.request.urlopen(target, timeout=timeout) as response:
                response.read()
                if response.status != 200:
                    raise RuntimeError(f"HTTP {response.status}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path}: {exc}")
        finally:
            latencies.append(time.monotonic() - start)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://localhost:8080")
    parser.add_argument("--duration", type=float, default=15.0)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    if args.duration <= 0 or args.concurrency <= 0:
        parser.error("duration and concurrency must be positive")
    latencies = []
    errors = []
    stop_at = time.monotonic() + args.duration
    started = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = [
            pool.submit(worker, args.url, args.timeout, stop_at, latencies, errors)
            for _ in range(args.concurrency)
        ]
        for future in futures:
            future.result()
    elapsed = max(0.001, time.monotonic() - started)
    if not latencies:
        print("no requests completed", file=sys.stderr)
        return 1
    ordered = sorted(latencies)
    p50 = statistics.median(ordered)
    p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
    print(
        f"requests={len(latencies)} rps={len(latencies) / elapsed:.1f} "
        f"p50_ms={p50 * 1000:.1f} p95_ms={p95 * 1000:.1f} "
        f"max_ms={ordered[-1] * 1000:.1f} errors={len(errors)}"
    )
    for error in errors[:10]:
        print("error:", error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
