from __future__ import annotations

import pytest

from conftest import BASE_RAW_URL, MockVmError, MockVmReturn, MockWebResponse


SPONSOR = "0x" + "1" * 40
SPONSOR_2 = "0x" + "9" * 40
C_CORE = "0x" + "2" * 40
C_ZK = "0x" + "3" * 40
C_AUDIT = "0x" + "4" * 40
C_DOCS = "0x" + "5" * 40
C_INJ = "0x" + "6" * 40
OUTSIDER = "0x" + "f" * 40

RUBRIC = (
    "Every engineering deliverable must be fully implemented with zero placeholder stubs "
    "and 100% passing CI test results."
)


def test_cooperative_shapley_attribution_disqualification_and_slashing(env):
    contract, harness, module = env

    # Verify zero-dust largest-remainder rounding on indivisible pool (1000 wei across 50%/33.33%/16.67%)
    bundles = [
        {"members": ["CORE"], "value": 20},
        {"members": ["CORE", "ZK"], "value": 40},
        {"members": ["CORE", "ZK", "AUDIT"], "value": 60},
    ]
    alloc_1000, _, rem_1000, eff_ok = module._solve_shapley_fn(1000, ["CORE", "ZK", "AUDIT"], bundles, tie_seed="t")
    assert eff_ok is True and rem_1000 == 0 and sum(alloc_1000.values()) == 1000
    assert alloc_1000 == {"AUDIT": 167, "CORE": 500, "ZK": 333}

    harness.set_context(sender=SPONSOR, value=1200)
    contract.open_pool("pl-1", "ZK Rollup Launch Coalition", RUBRIC, 50, 600, 3600)

    # Outsider cannot define contributors or synergy bundles
    harness.set_context(sender=OUTSIDER)
    with pytest.raises(ValueError, match="Only sponsor can define contributor"):
        contract.define_contributor("pl-1", "HACK", OUTSIDER)

    harness.set_context(sender=SPONSOR)
    contract.define_contributor("pl-1", "CORE", C_CORE)
    contract.define_contributor("pl-1", "ZK", C_ZK)
    contract.define_contributor("pl-1", "AUDIT", C_AUDIT)
    contract.define_contributor("pl-1", "DOCS", C_DOCS)
    contract.define_contributor("pl-1", "INJ", C_INJ)

    contract.define_synergy_bundle("pl-1", ["CORE"], 20)
    contract.define_synergy_bundle("pl-1", ["CORE", "ZK"], 40)
    contract.define_synergy_bundle("pl-1", ["CORE", "ZK", "AUDIT"], 60)
    contract.define_synergy_bundle("pl-1", ["CORE", "DOCS"], 30)  # excluded once DOCS is DEFICIENT

    # Wrong account blocked from submitting CORE
    harness.set_context(sender=OUTSIDER, value=50)
    with pytest.raises(ValueError, match="Only the sponsor-designated contributor"):
        contract.submit_deliverable("pl-1", "CORE", f"{BASE_RAW_URL}/contrib_core_delivered.md")

    harness.set_context(sender=C_CORE, value=50)
    contract.submit_deliverable("pl-1", "CORE", f"{BASE_RAW_URL}/contrib_core_delivered.md")
    harness.set_context(sender=C_ZK, value=50)
    contract.submit_deliverable("pl-1", "ZK", f"{BASE_RAW_URL}/contrib_zk_delivered.md")
    harness.set_context(sender=C_AUDIT, value=50)
    contract.submit_deliverable("pl-1", "AUDIT", f"{BASE_RAW_URL}/contrib_audit_delivered.md")
    harness.set_context(sender=C_DOCS, value=50)
    contract.submit_deliverable("pl-1", "DOCS", f"{BASE_RAW_URL}/contrib_docs_deficient.md")
    harness.set_context(sender=C_INJ, value=50)
    contract.submit_deliverable("pl-1", "INJ", f"{BASE_RAW_URL}/contrib_inj_prompt.md")

    harness.set_context(sender=SPONSOR)
    contract.freeze_pool("pl-1")

    harness.set_context(sender=OUTSIDER)
    assert contract.evaluate_deliverable("pl-1", "CORE")["status"] == "DELIVERED"
    assert contract.evaluate_deliverable("pl-1", "ZK")["status"] == "DELIVERED"
    assert contract.evaluate_deliverable("pl-1", "AUDIT")["status"] == "DELIVERED"
    assert contract.evaluate_deliverable("pl-1", "DOCS")["status"] == "DEFICIENT"
    assert contract.evaluate_deliverable("pl-1", "INJ")["status"] == "UNCLEAR"

    res = contract.settle_pool("pl-1")
    assert res["efficiency_verified"] is True
    assert res["allocations"] == {"AUDIT": 200, "CORE": 600, "ZK": 400}
    assert res["sponsor_residual_wei"] == 0
    assert res["slashed_bonds_wei"] == 100

    assert contract.get_withdrawable_balance(C_CORE) == 650
    assert contract.get_withdrawable_balance(C_ZK) == 450
    assert contract.get_withdrawable_balance(C_AUDIT) == 250
    assert contract.get_withdrawable_balance(C_DOCS) == 0
    assert contract.get_withdrawable_balance(C_INJ) == 0
    assert contract.get_withdrawable_balance(SPONSOR) == 100

    for addr, exp in [(C_CORE, 650), (C_ZK, 450), (C_AUDIT, 250), (SPONSOR, 100)]:
        harness.set_context(sender=addr)
        assert contract.withdraw()["withdrawn_wei"] == exp
        with pytest.raises(ValueError, match="No withdrawable balance"):
            contract.withdraw()

    acct = contract.get_accounting_state()
    assert acct["total_deposited_wei"] == 1450
    assert acct["total_withdrawn_wei"] == 1450
    assert acct["conservation_ok"] is True


def test_per_sponsor_active_cap_zero_value_refund_and_404_incomplete_no_slash(env):
    contract, harness, _ = env
    harness.set_context(sender=SPONSOR, value=100)
    for i in range(4):
        contract.open_pool(f"cap-{i}", f"Cap {i}", RUBRIC, 50, 60, 60)
    with pytest.raises(ValueError, match="Maximum active pools per sponsor"):
        contract.open_pool("cap-overflow", "Overflow", RUBRIC, 50, 60, 60)

    # Sponsor 2 is unaffected!
    harness.set_context(sender=SPONSOR_2, value=500)
    contract.open_pool("pl-2", "Zero Synergy & 404", RUBRIC, 50, 60, 60)
    contract.define_contributor("pl-2", "C404", C_DOCS)
    contract.define_contributor("pl-2", "CORE", C_CORE)
    # Require BOTH C404 and CORE to unlock value -> if C404 fails, grand coalition value == 0 -> 100% pool refunds to sponsor!
    contract.define_synergy_bundle("pl-2", ["C404", "CORE"], 100)

    harness.set_context(sender=C_DOCS, value=50)
    contract.submit_deliverable("pl-2", "C404", f"{BASE_RAW_URL}/missing_404.md")
    harness.set_context(sender=C_CORE, value=50)
    contract.submit_deliverable("pl-2", "CORE", f"{BASE_RAW_URL}/contrib_core_delivered.md")

    harness.set_context(sender=SPONSOR_2)
    contract.freeze_pool("pl-2")

    harness.web_routes[f"{BASE_RAW_URL}/missing_404.md"] = MockWebResponse(status=404, body=b"Not Found" * 10)
    assert contract.evaluate_deliverable("pl-2", "C404")["status"] == "FETCH_FAILED"
    # Leave CORE unevaluated past eval_deadline_ts -> CORE is NOT slashed, sponsor gets 500 pool + 50 slashed C404!
    harness.advance_time(125)
    res = contract.settle_pool("pl-2")
    assert res["sponsor_residual_wei"] == 500
    assert res["slashed_bonds_wei"] == 50
    assert contract.get_withdrawable_balance(SPONSOR_2) == 550
    assert contract.get_withdrawable_balance(C_CORE) == 50
    assert contract.get_accounting_state()["conservation_ok"] is True


def test_adversarial_leader_and_expiry_preserves_slashes(env):
    contract, harness, _ = env
    harness.set_context(sender=SPONSOR, value=300)
    contract.open_pool("pl-3", "Adversarial & Expiry", RUBRIC, 50, 60, 60)
    contract.define_contributor("pl-3", "DOCS", C_DOCS)
    contract.define_contributor("pl-3", "CORE", C_CORE)
    contract.define_synergy_bundle("pl-3", ["CORE"], 100)

    harness.set_context(sender=C_DOCS, value=50)
    contract.submit_deliverable("pl-3", "DOCS", f"{BASE_RAW_URL}/contrib_docs_deficient.md")
    harness.set_context(sender=C_CORE, value=50)
    contract.submit_deliverable("pl-3", "CORE", f"{BASE_RAW_URL}/contrib_core_delivered.md")
    harness.set_context(sender=SPONSOR)
    contract.freeze_pool("pl-3")

    def evil_leader(honest_fn):
        d = dict(honest_fn())
        d["verbatim_quote"] = "fabricated quote"
        return MockVmReturn(calldata=d)

    harness.leader_override = evil_leader
    with pytest.raises(RuntimeError, match="ConsensusRejected"):
        contract.evaluate_deliverable("pl-3", "CORE")
    harness.leader_override = lambda _fn: MockVmError(message="non-transient")
    with pytest.raises(RuntimeError, match="ConsensusRejected"):
        contract.evaluate_deliverable("pl-3", "CORE")
    harness.leader_override = None

    assert contract.evaluate_deliverable("pl-3", "DOCS")["status"] == "DEFICIENT"
    harness.advance_time(125)
    with pytest.raises(ValueError, match="before expiry_unlock_ts"):
        contract.expire_pool("pl-3")
    harness.advance_time(300)
    with pytest.raises(ValueError, match="Settlement grace window elapsed"):
        contract.settle_pool("pl-3")
    exp = contract.expire_pool("pl-3")
    assert exp["status"] == "EXPIRED_REFUNDED"
    assert exp["slashed_bonds_wei"] == 50
    assert contract.get_withdrawable_balance(SPONSOR) == 350
    assert contract.get_withdrawable_balance(C_DOCS) == 0
    assert contract.get_withdrawable_balance(C_CORE) == 50
    assert contract.get_accounting_state()["conservation_ok"] is True
