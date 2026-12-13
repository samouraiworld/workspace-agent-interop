"""Z3 SMT formal proofs for workspace-agent-interop (wc.agent.v0.1) security invariants.

Each theorem models the transition predicates of ``AttenuationEngine.exchange()``,
``ResourcePolicyEngine.evaluate_instance()``, and ``IntrospectionCache.store_if_fresh()``
over unconstrained symbolic inputs (including invalid/adversarial inputs such as empty
``resource_ids``, depth >= 2 parents, audience pivots, and stale cache epochs).

Every theorem checks:
  1. Non-vacuity: the model admits both accepted and rejected executions (both SAT).
  2. Safety: no symbolic input can produce an accepted/allowed violation (UNSAT).
"""

from __future__ import annotations

import sys
from dataclasses import dataclass

from z3 import And, BitVec, BitVecVal, Bool, If, Implies, Int, Not, Or, Solver, sat, unsat


@dataclass(frozen=True)
class ProofResult:
    name: str
    proved: bool
    detail: str


def _prove_transition_safety(
    name: str,
    model: list[object],
    *,
    witness_accept: object,
    witness_reject: object,
    bad_state: object,
) -> ProofResult:
    """Verify non-vacuity (both accept and reject reachable) and UNSAT of bad_state."""
    for label, witness in (("accept", witness_accept), ("reject", witness_reject)):
        s = Solver()
        s.add(*model)
        s.add(witness)
        if s.check() != sat:
            return ProofResult(name, False, f"Vacuous model: {label} witness is unsatisfiable.")

    solver = Solver()
    solver.add(*model)
    solver.add(bad_state)
    result = solver.check()
    if result == unsat:
        return ProofResult(name, True, "UNSAT (no counterexample exists; accept/reject reachable)")
    return ProofResult(name, False, f"Counterexample found: {solver.model()}")


def _bv_subset(sub: object, sup: object, zero: object) -> object:
    return (sub & ~sup) == zero  # type: ignore[operator]


def prove_t1_scope_attenuation() -> ProofResult:
    """T1: Multi-hop RFC 8693 exchange accepts iff scopes stay within S_human ∩ S_rule."""
    width = 16
    zero = BitVecVal(0, width)
    s_human = BitVec("s_human", width)
    s_rule_1 = BitVec("s_rule_1", width)
    s_rule_2 = BitVec("s_rule_2", width)
    req_d1 = BitVec("req_d1", width)
    req_d2 = BitVec("req_d2", width)

    accept_d1 = Bool("accept_d1")
    accept_d2 = Bool("accept_d2")

    # Exact transition predicates from AttenuationEngine.exchange()
    model: list[object] = [
        accept_d1 == And(req_d1 != zero, _bv_subset(req_d1, s_human & s_rule_1, zero)),
        accept_d2
        == And(accept_d1, req_d2 != zero, _bv_subset(req_d2, req_d1 & s_rule_2, zero)),
    ]
    bad_state = Or(
        And(
            accept_d1,
            Or(
                req_d1 == zero,
                Not(_bv_subset(req_d1, s_human, zero)),
                Not(_bv_subset(req_d1, s_rule_1, zero)),
            ),
        ),
        And(
            accept_d2,
            Or(
                req_d2 == zero,
                Not(_bv_subset(req_d2, req_d1, zero)),
                Not(_bv_subset(req_d2, s_human, zero)),
                Not(_bv_subset(req_d2, s_rule_1, zero)),
                Not(_bv_subset(req_d2, s_rule_2, zero)),
            ),
        ),
    )
    return _prove_transition_safety(
        "T1_scope_attenuation_monotonicity",
        model,
        witness_accept=accept_d2,
        witness_reject=And(accept_d1, Not(accept_d2)),
        bad_state=bad_state,
    )


def prove_t2_resource_confinement() -> ProofResult:
    """T2: Unconstrained resource_ids (including empty 0) fail closed at D1, D2, and RS."""
    width = 16
    zero = BitVecVal(0, width)
    r_consent = BitVec("r_consent", width)
    req_d1 = BitVec("req_d1", width)
    req_d2 = BitVec("req_d2", width)
    rs_delegated = BitVec("rs_delegated", width)
    target_bit = BitVec("target_bit", width)

    accept_d1 = Bool("accept_d1")
    accept_d2 = Bool("accept_d2")
    rs_allows = Bool("rs_allows")

    # Guards match AttenuationEngine.exchange() lines 388-414 and ResourcePolicyEngine line 220.
    model: list[object] = [
        target_bit != zero,
        accept_d1
        == And(
            req_d1 != zero,
            Implies(r_consent != zero, _bv_subset(req_d1, r_consent, zero)),
        ),
        accept_d2 == And(accept_d1, req_d2 != zero, _bv_subset(req_d2, req_d1, zero)),
        # RS inspects either a minted D2 binding or an arbitrary (possibly empty) token binding.
        rs_allows == And(rs_delegated != zero, _bv_subset(target_bit, rs_delegated, zero)),
    ]
    bad_state = Or(
        # Empty resource_ids must never be accepted at D1, D2, or RS
        And(req_d1 == zero, accept_d1),
        And(req_d2 == zero, accept_d2),
        And(rs_delegated == zero, rs_allows),
        # For a minted D2 token (rs_delegated == req_d2), target cannot escape D1 or consent
        And(
            accept_d2,
            rs_delegated == req_d2,
            rs_allows,
            Or(
                Not(_bv_subset(target_bit, req_d1, zero)),
                And(r_consent != zero, Not(_bv_subset(target_bit, r_consent, zero))),
            ),
        ),
    )
    return _prove_transition_safety(
        "T2_resource_confinement_fail_closed",
        model,
        witness_accept=And(accept_d2, rs_delegated == req_d2, rs_allows),
        witness_reject=And(req_d1 == zero, Not(accept_d1)),
        bad_state=bad_state,
    )


def prove_t3_ttl_depth_and_audience_pivot() -> ProofResult:
    """T3: Unconstrained hop transition proves depth <= 2, no audience pivot, and TTL clamping."""
    max_ttl = 300
    max_depth = 2

    now = Int("now")
    parent_depth = Int("parent_depth")
    next_depth = Int("next_depth")
    parent_aud = Int("parent_aud")
    req_aud = Int("req_aud")
    exp_sub = Int("exp_sub")
    exp_consent = Int("exp_consent")
    exp_actor = Int("exp_actor")
    rule_max_ttl = Int("rule_max_ttl")
    req_ttl = Int("req_ttl")
    t_max = Int("t_max")
    exp_out = Int("exp_out")
    accept = Bool("accept")

    def z3_min(a: object, b: object) -> object:
        return If(a <= b, a, b)  # type: ignore[operator]

    # Exact transition semantics from AttenuationEngine.exchange() over arbitrary parent_depth >= 0
    model: list[object] = [
        now >= 0,
        parent_depth >= 0,
        rule_max_ttl >= 1,
        next_depth == parent_depth + 1,
        t_max == z3_min(rule_max_ttl, max_ttl),
        exp_out
        == z3_min(
            z3_min(now + req_ttl, now + t_max),
            z3_min(z3_min(exp_sub, exp_consent), exp_actor),
        ),
        accept
        == And(
            exp_sub > now,
            exp_consent > now,
            exp_actor > now,
            next_depth <= max_depth,
            Implies(parent_depth > 0, parent_aud == req_aud),
            req_ttl >= 1,
            req_ttl <= t_max,
            exp_out - now >= 1,
        ),
    ]
    bad_state = Or(
        # 3rd-hop (parent_depth >= 2) must NEVER be accepted
        And(parent_depth >= 2, accept),
        # Cross-audience pivot at depth >= 2 must NEVER be accepted
        And(parent_depth > 0, parent_aud != req_aud, accept),
        # Any accepted token must strictly satisfy all TTL & expiry bounds
        And(
            accept,
            Or(
                next_depth > max_depth,
                exp_out <= now,
                exp_out > now + max_ttl,
                exp_out > now + rule_max_ttl,
                exp_out > exp_sub,
                exp_out > exp_consent,
                exp_out > exp_actor,
            ),
        ),
    )
    return _prove_transition_safety(
        "T3_ttl_depth_and_audience_pivot",
        model,
        witness_accept=And(parent_depth == 1, accept),
        witness_reject=And(parent_depth == 2, Not(accept)),
        bad_state=bad_state,
    )


def prove_t4_confidential_and_e2ee_non_bypass() -> ProofResult:
    """T4: ResourcePolicyEngine.evaluate_instance never permits confidential/E2EE/un-ACL'd docs."""
    token_active = Bool("token_active")
    time_valid = Bool("time_valid")
    aud_match = Bool("aud_match")
    claims_complete = Bool("claims_complete")
    conf_claim_denied = Bool("conf_claim_denied")
    scope_ok = Bool("scope_ok")
    res_bound = Bool("res_bound")
    res_exists = Bool("res_exists")
    res_confidential = Bool("res_confidential")
    res_e2ee = Bool("res_e2ee")
    sub_in_acl = Bool("sub_in_acl")

    allowed = Bool("allowed")
    http_status = Int("http_status")

    token_ok = And(token_active, time_valid, aud_match, claims_complete, conf_claim_denied)
    instance_ok = And(
        token_ok,
        scope_ok,
        res_bound,
        res_exists,
        Not(res_confidential),
        Not(res_e2ee),
        sub_in_acl,
    )

    model: list[object] = [
        allowed == instance_ok,
        http_status
        == If(
            Not(token_ok),
            401,
            If(Not(scope_ok), 403, If(instance_ok, 200, 403)),
        ),
    ]
    bad_state = Or(
        And(
            allowed,
            Or(
                res_confidential,
                res_e2ee,
                Not(sub_in_acl),
                Not(res_bound),
                Not(res_exists),
                Not(token_active),
                Not(scope_ok),
                Not(conf_claim_denied),
            ),
        ),
        And(allowed, http_status != 200),
        # Non-oracle property: once token_ok & scope_ok, all instance denials map to 403.
        And(token_ok, scope_ok, Not(allowed), http_status != 403),
    )
    return _prove_transition_safety(
        "T4_confidential_e2ee_and_non_oracle",
        model,
        witness_accept=allowed,
        witness_reject=And(token_ok, scope_ok, res_confidential, Not(allowed)),
        bad_state=bad_state,
    )


def prove_t5_introspection_cache_epoch_safety() -> ProofResult:
    """T5: In-flight introspection started before invalidate_all() can never populate the cache."""
    max_ttl = Int("max_ttl")
    started_mono = Int("started_mono")
    now_mono = Int("now_mono")
    wall_now = Int("wall_now")
    token_exp = Int("token_exp")
    observed_epoch = Int("observed_epoch")
    current_epoch = Int("current_epoch")
    active = Bool("active")
    stored = Bool("stored")
    expires_at_mono = Int("expires_at_mono")

    remaining_wall = token_exp - wall_now
    effective_ttl = If(max_ttl <= remaining_wall, max_ttl, remaining_wall)

    model: list[object] = [
        max_ttl >= 0,
        now_mono >= started_mono,
        current_epoch >= observed_epoch,
        expires_at_mono == started_mono + effective_ttl,
        stored
        == And(
            max_ttl > 0,
            active,
            remaining_wall > 0,
            now_mono < expires_at_mono,
            observed_epoch == current_epoch,
        ),
    ]
    bad_state = And(
        stored,
        Or(
            observed_epoch < current_epoch,
            Not(active),
            token_exp <= wall_now,
            expires_at_mono > started_mono + max_ttl,
            expires_at_mono > started_mono + (token_exp - wall_now),
            now_mono >= expires_at_mono,
        ),
    )
    return _prove_transition_safety(
        "T5_introspection_cache_revocation_epoch",
        model,
        witness_accept=stored,
        witness_reject=And(observed_epoch < current_epoch, Not(stored)),
        bad_state=bad_state,
    )


def run_all_proofs() -> list[ProofResult]:
    return [
        prove_t1_scope_attenuation(),
        prove_t2_resource_confinement(),
        prove_t3_ttl_depth_and_audience_pivot(),
        prove_t4_confidential_and_e2ee_non_bypass(),
        prove_t5_introspection_cache_epoch_safety(),
    ]


def main() -> int:
    results = run_all_proofs()
    failed = 0
    for res in results:
        status = "PROVED" if res.proved else "FAILED"
        print(f"[{status}] {res.name}: {res.detail}")
        if not res.proved:
            failed += 1
    print(f"Summary: {len(results) - failed}/{len(results)} Z3 SMT theorems proved.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
