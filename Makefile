.PHONY: help verify demo lint clean

help:
	@echo "Targets:"
	@echo "  make verify  - Run full conformance, unit, and security verification suite"
	@echo "  make demo    - Run self-contained 5-minute local MCP + Menshen + revocation demo"
	@echo "  make lint    - Run static analysis, strict typing, and formatting checks"
	@echo "  make clean   - Remove local caches and temporary artifacts"

verify:
	@echo "Phase 1 scaffolding active: specification and implementation plan are ready in spec/v0.1.md and PLAN.md."
	@test -f spec/v0.1.md && test -f PLAN.md

demo:
	@echo "Demo harness will be implemented in Milestone M2 (see PLAN.md)."

lint:
	@echo "Lint checks will be wired in Milestone M1 (ruff + mypy --strict)."

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache __pycache__ dist build
