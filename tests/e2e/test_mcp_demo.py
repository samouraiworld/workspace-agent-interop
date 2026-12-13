"""End-to-end test for the local MCP + Menshen + Docs 6.x demonstrator."""

from __future__ import annotations

from examples.mcp_lasuite_docs.run_demo import run_live_demo


def test_mcp_live_demo_passes_all_invariants() -> None:
    assert run_live_demo() == 0
