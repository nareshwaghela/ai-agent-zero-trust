"""End-to-end token issuance plus read latency, against a local test API."""
import argparse
import json
import math
import platform
import statistics
import time
from pathlib import Path

from agent_zero_trust.client import SecureAgentClient


def percentile(samples, p):
    return sorted(samples)[math.ceil(len(samples) * p) - 1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.requests < 1 or args.warmup < 0:
        parser.error("requests must be positive and warmup nonnegative")
    with SecureAgentClient() as client:
        for _ in range(args.warmup):
            client.read_documents()
        samples = []
        start = time.perf_counter()
        for _ in range(args.requests):
            before = time.perf_counter()
            client.read_documents()
            samples.append((time.perf_counter() - before) * 1000)
        elapsed = time.perf_counter() - start
    result = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "iterations": args.requests,
        "warmup": args.warmup,
        "mean_ms": round(statistics.mean(samples), 3),
        "p50_ms": round(percentile(samples, .50), 3),
        "p95_ms": round(percentile(samples, .95), 3),
        "p99_ms": round(percentile(samples, .99), 3),
        "sequential_operations_per_second": round(args.requests / elapsed, 2),
    }
    content = json.dumps(result, indent=2)
    print(content)
    if args.output:
        args.output.write_text(content + "\n")


if __name__ == "__main__":
    main()
