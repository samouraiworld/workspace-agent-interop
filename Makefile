.PHONY: help verify formal demo lint clean

help:
	@echo "Targets:"
	@echo "  make verify  - Run lint, mypy --strict, Z3 SMT proofs, pytest+Hypothesis, and security mutation gate"
	@echo "  make formal  - Run Z3 SMT invariant proofs and security mutation verification gate"
	@echo "  make demo    - Run self-contained local conformance scorecard"
	@echo "  make lint    - Run ruff check and mypy --strict"
	@echo "  make clean   - Remove local caches and temporary artifacts"

verify: lint formal
	uv run pytest -v

formal:
	uv run python formal/verify_invariants.py
	uv run python scripts/mutation_check.py

demo:
	uv run python -m examples.mcp_lasuite_docs.run_demo
	uv run python -m conformance.runner

lint:
	uv run ruff check src conformance examples tests formal scripts
	uv run mypy src conformance examples tests formal scripts

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache __pycache__ dist build
