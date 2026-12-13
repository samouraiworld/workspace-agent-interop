"""End-to-end real loopback HTTP conformance test executing CONF-01..CONF-14."""

from __future__ import annotations

from conformance.runner import LocalLoopbackAdapter, run_conformance_suite


def test_full_v01_conformance_matrix_over_real_loopback_http() -> None:
    results = run_conformance_suite(LocalLoopbackAdapter(cache_ttl_seconds=0.3))
    assert len(results) == 14
    assert all(r.passed for r in results), [r for r in results if not r.passed]
