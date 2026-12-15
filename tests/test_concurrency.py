"""Concurrency tests for Gate 04: contextvars provenance version isolation."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from firewall.provenance import get_version, using_version


def test_provenance_version_isolated_across_threads() -> None:
    """Concurrent threads switching between v1 and v2 must never leak version state."""
    num_threads = 10
    iterations = 80
    barrier = threading.Barrier(num_threads)
    errors: list[str] = []

    def worker(idx: int) -> None:
        target = "v1" if idx % 2 == 0 else "v2"
        other = "v2" if target == "v1" else "v1"
        barrier.wait()
        for step in range(iterations):
            with using_version(target):
                observed = get_version()
                if observed != target:
                    errors.append(f"thread={idx} step={step}: expected {target}, got {observed}")
                    return
                # Nested context switch and restore
                with using_version(other):
                    if get_version() != other:
                        errors.append(f"thread={idx} step={step} nested: expected {other}, got {get_version()}")
                        return
                if get_version() != target:
                    errors.append(f"thread={idx} step={step} after nested: expected {target}, got {get_version()}")
                    return

    with ThreadPoolExecutor(max_workers=num_threads) as pool:
        list(pool.map(worker, range(num_threads)))

    assert errors == [], f"Cross-thread provenance version leaks detected: {errors[:5]}"
    assert get_version() == "v2"
