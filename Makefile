.PHONY: help verify demo lint clean

help:
	@echo "Targets:"
	@echo "  make verify  - Run lint, mypy --strict, unit tests, and full CONF-01..CONF-14 HTTP suite"
	@echo "  make demo    - Run self-contained local conformance scorecard"
	@echo "  make lint    - Run ruff check and mypy --strict"
	@echo "  make clean   - Remove local caches and temporary artifacts"

verify: lint
	uv run pytest -v

demo:
	uv run python -m examples.mcp_lasuite_docs.run_demo
	uv run python -m conformance.runner

lint:
	uv run ruff check src conformance examples tests
	uv run mypy src conformance examples tests

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache __pycache__ dist build
