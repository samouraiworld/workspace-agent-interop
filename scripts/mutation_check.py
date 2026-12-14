"""Deterministic security mutation verification gate for workspace-agent-interop.

Applies targeted mutations to critical security predicates inside an isolated temporary
copy of ``src/`` (never modifying the working tree):
  1. Verifies that an unmutated isolated copy imports from ``tmp_src`` (no shadowing)
     and passes all targeted test modules cleanly (exit code 0).
  2. Applies each security mutant and requires pytest exit code 1 (``TESTS_FAILED``).
     Collection, usage, or infrastructure errors (exit code >= 2) fail the gate rather
     than counting as kills.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"

PYTEST_EXIT_OK = 0
PYTEST_EXIT_TESTS_FAILED = 1


@dataclass(frozen=True)
class SecurityMutant:
    name: str
    rel_path: str
    original: str
    mutated: str
    target_tests: tuple[str, ...]


MUTANTS: tuple[SecurityMutant, ...] = (
    SecurityMutant(
        name="jws_crit_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original='if "crit" in header:',
        mutated='if False and "crit" in header:',
        target_tests=("tests/test_properties.py",),
    ),
    SecurityMutant(
        name="jti_replay_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if replay_key in self._seen_jtis:",
        mutated="if False and replay_key in self._seen_jtis:",
        target_tests=("tests/unit/test_attenuation.py",),
    ),
    SecurityMutant(
        name="empty_resource_ids_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if not requested_resources:",
        mutated="if False and not requested_resources:",
        target_tests=("tests/unit/test_attenuation.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="scope_subset_escalation",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if not set(requested_scopes).issubset(effective_allowed):",
        mutated="if False and not set(requested_scopes).issubset(effective_allowed):",
        target_tests=("tests/unit/test_attenuation.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="depth2_resource_escape",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if not set(requested_resources).issubset(set(subject.parent_resource_ids)):",
        mutated=(
            "if False and not set(requested_resources).issubset(set(subject.parent_resource_ids)):"
        ),
        target_tests=("tests/unit/test_attenuation.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="depth2_missing_parent_audience_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if not subject.parent_audience:",
        mutated="if False and not subject.parent_audience:",
        target_tests=("tests/unit/test_attenuation.py",),
    ),
    SecurityMutant(
        name="depth2_audience_pivot_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if subject.parent_audience != request.audience:",
        mutated="if False and subject.parent_audience != request.audience:",
        target_tests=("tests/unit/test_attenuation.py",),
    ),
    SecurityMutant(
        name="depth2_missing_parent_resources_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if not subject.parent_resource_ids:",
        mutated="if False and not subject.parent_resource_ids:",
        target_tests=("tests/unit/test_attenuation.py",),
    ),
    SecurityMutant(
        name="actor_ed25519_sig_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="pubkey.verify(sig, signing_input)",
        mutated="pass",
        target_tests=("tests/unit/test_attenuation.py",),
    ),
    SecurityMutant(
        name="actor_audience_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if aud != self._expected_audience:",
        mutated="if False and aud != self._expected_audience:",
        target_tests=("tests/unit/test_attenuation.py",),
    ),
    SecurityMutant(
        name="may_act_enforcement_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if subject.may_act is not None:",
        mutated="if False and subject.may_act is not None:",
        target_tests=("tests/unit/test_attenuation.py",),
    ),
    SecurityMutant(
        name="ttl_overflow_bypass",
        rel_path="workspace_agent_auth/attenuation.py",
        original="if request.requested_ttl <= 0 or request.requested_ttl > t_max:",
        mutated="if False and (request.requested_ttl <= 0 or request.requested_ttl > t_max):",
        target_tests=("tests/unit/test_attenuation.py",),
    ),
    SecurityMutant(
        name="confidential_resource_bypass",
        rel_path="workspace_agent_auth/policy.py",
        original='if resource.confidential or resource.encryption_tier != "standard":',
        mutated='if False and (resource.confidential or resource.encryption_tier != "standard"):',
        target_tests=("tests/test_properties.py",),
    ),
    SecurityMutant(
        name="rs_audience_mismatch_bypass",
        rel_path="workspace_agent_auth/policy.py",
        original="if introspection.aud != self._self_audience:",
        mutated="if False and introspection.aud != self._self_audience:",
        target_tests=("tests/unit/test_policy_cache.py",),
    ),
    SecurityMutant(
        name="collection_acl_bypass",
        rel_path="workspace_agent_auth/policy.py",
        original="if introspection.sub not in item.allowed_subjects:",
        mutated="if False and introspection.sub not in item.allowed_subjects:",
        target_tests=("tests/unit/test_policy_cache.py",),
    ),
    SecurityMutant(
        name="cache_invalidation_epoch_race",
        rel_path="workspace_agent_auth/policy.py",
        original="if observed_epoch != self._epoch:",
        mutated="if False and observed_epoch != self._epoch:",
        target_tests=("tests/test_properties.py",),
    ),
    SecurityMutant(
        name="audit_chain_prev_hash_bypass",
        rel_path="workspace_agent_auth/audit.py",
        original="if event.prev_hash_sha256 != expected_prev:",
        mutated="if False and event.prev_hash_sha256 != expected_prev:",
        target_tests=("tests/unit/test_audit.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="drf_delegated_create_bypass",
        rel_path="workspace_agent_auth/lasuite_adapter.py",
        original=(
            "# Standard DRF create (and any action mapped to :create) "
            "fails closed unless opted in.\n"
            "        if (\n"
            "            decision.allowed\n"
            '            and (action == "create" or required_scope.endswith(":create"))'
        ),
        mutated=(
            "# Standard DRF create (and any action mapped to :create) "
            "fails closed unless opted in.\n"
            "        if (\n"
            "            False and decision.allowed\n"
            '            and (action == "create" or required_scope.endswith(":create"))'
        ),
        target_tests=("tests/unit/test_lasuite_adapter.py",),
    ),
)


def _run_pytest_against(
    tmp_src: Path, test_paths: tuple[str, ...]
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{tmp_src}{os.pathsep}{ROOT}"
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-x",
            "--no-header",
            "-o",
            f"pythonpath={tmp_src}",
            *test_paths,
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def verify_isolated_baseline() -> None:
    """Confirm isolated copy imports from tmp_src (not editable ROOT/src) and passes baseline."""
    all_tests = tuple(sorted({t for m in MUTANTS for t in m.target_tests}))
    with tempfile.TemporaryDirectory(prefix="wai-baseline-") as tmp:
        tmp_src = Path(tmp) / "src"
        shutil.copytree(SRC_DIR, tmp_src)

        env = dict(os.environ)
        env["PYTHONPATH"] = f"{tmp_src}{os.pathsep}{ROOT}"
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import workspace_agent_auth; print(workspace_agent_auth.__file__)",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        loaded_from = probe.stdout.strip()
        if probe.returncode != 0 or not Path(loaded_from).resolve().is_relative_to(
            tmp_src.resolve()
        ):
            raise RuntimeError(
                f"Isolation check failed: expected import under {tmp_src}, got {loaded_from!r} "
                f"(rc={probe.returncode}, stderr={probe.stderr!r})."
            )

        baseline = _run_pytest_against(tmp_src, all_tests)
        if baseline.returncode != PYTEST_EXIT_OK:
            raise RuntimeError(
                f"Clean baseline failed (rc={baseline.returncode}):\n"
                f"{baseline.stdout}\n{baseline.stderr}"
            )


def run_mutant(mutant: SecurityMutant) -> tuple[str, str]:
    """Return ('KILLED' | 'SURVIVED' | 'ERROR', detail)."""
    with tempfile.TemporaryDirectory(prefix="wai-mutant-") as tmp:
        tmp_src = Path(tmp) / "src"
        shutil.copytree(SRC_DIR, tmp_src)
        target_file = tmp_src / mutant.rel_path
        content = target_file.read_text(encoding="utf-8")
        count = content.count(mutant.original)
        if count != 1:
            return (
                "ERROR",
                f"expected 1 occurrence in {mutant.rel_path}, found {count}",
            )
        target_file.write_text(
            content.replace(mutant.original, mutant.mutated, 1),
            encoding="utf-8",
        )
        proc = _run_pytest_against(tmp_src, mutant.target_tests)
        if proc.returncode == PYTEST_EXIT_TESTS_FAILED:
            return ("KILLED", "pytest exit 1 (assertion/test failure)")
        if proc.returncode == PYTEST_EXIT_OK:
            return ("SURVIVED", "tests passed despite mutation")
        snippet = (proc.stderr or proc.stdout).strip().splitlines()
        tail = snippet[-1] if snippet else ""
        return ("ERROR", f"unexpected pytest exit {proc.returncode}: {tail}")


def main() -> int:
    verify_isolated_baseline()
    print("[BASELINE] Clean isolated copy verified (import isolated, tests PASS).")

    failed: list[str] = []
    for mutant in MUTANTS:
        status, detail = run_mutant(mutant)
        print(f"[{status}] {mutant.name} ({mutant.rel_path}) — {detail}")
        if status != "KILLED":
            failed.append(mutant.name)
    total = len(MUTANTS)
    print(f"Summary: {total - len(failed)}/{total} security mutants killed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
