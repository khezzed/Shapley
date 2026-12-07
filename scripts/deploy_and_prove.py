import base64
import hashlib
import json
import pathlib
import subprocess
import time
import urllib.request
from datetime import datetime, timezone

import requests
from genlayer_py import create_account, create_client
from genlayer_py.chains import studionet
from genlayer_py.types import TransactionHashVariant

ENDPOINT = "https://studio.genlayer.com/api"
EXPLORER_BASE = "https://explorer-studio.genlayer.com"

RUBRIC = (
    "Every engineering deliverable must be fully implemented with zero placeholder stubs "
    "and 100% passing CI test results."
)


def _log(msg: str) -> None:
    print(msg, flush=True)


def _git_info() -> tuple[str, str]:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    remote = subprocess.check_output(["git", "remote", "get-url", "origin"], text=True).strip()
    if remote.endswith(".git"):
        remote = remote[:-4]
    return sha, remote


def _hex(tx) -> str:
    h = tx.hex() if isinstance(tx, (bytes, bytearray)) else str(tx)
    return h if h.startswith("0x") else f"0x{h}"


def _retry(fn, n: int = 6):
    last = None
    for i in range(n):
        try:
            return fn()
        except Exception as e:
            last = e
            if i < n - 1:
                time.sleep((i + 1) * 4)
                continue
            raise last


def _make_client():
    ac = create_account()
    cl = create_client(chain=studionet, endpoint=ENDPOINT, account=ac)
    return cl, ac


def _fees(cl) -> dict:
    est = _retry(lambda: cl.estimate_transaction_fees())
    return {"distribution": est["distribution"], "feeValue": est["feeValue"]}


def _wait(cl, tx):
    return _retry(
        lambda: cl.wait_for_transaction_receipt(
            transaction_hash=tx, wait_until="finalized", interval=3000, retries=120, full_transaction=True
        )
    )


def _summarize(tx_hex: str, receipt: dict, label: str, expected_failure: bool = False) -> dict:
    cd = receipt.get("consensus_data") or {}
    lrs = cd.get("leader_receipt") or []
    exec_res = "UNKNOWN"
    err = None
    if lrs and isinstance(lrs[0], dict):
        exec_res = str(lrs[0].get("execution_result", "UNKNOWN"))
        if exec_res != "SUCCESS":
            r = lrs[0].get("result")
            p = r.get("payload") if isinstance(r, dict) else None
            if isinstance(p, dict):
                p = p.get("readable") or str(p)
            err = p or (lrs[0].get("genvm_result") or {}).get("stderr") or lrs[0].get("error")
    return {
        "label": label,
        "tx_hash": tx_hex,
        "explorer_url": f"{EXPLORER_BASE}/transactions/{tx_hex}",
        "expected_failure": expected_failure,
        "leader_execution_result": exec_res,
        "leader_error": err,
        "votes": cd.get("votes") or {},
    }


def _write(cl, addr: str, fn: str, args: list, label: str, records: list[dict], value: int = 0, expected_failure: bool = False):
    _log(f"TX [{label}] {fn}({args}) value={value}...")
    tx = _retry(lambda: cl.write_contract(address=addr, function_name=fn, args=args, value=value, leader_only=False, fees=_fees(cl)))
    tx_hex = _hex(tx)
    rcpt = _wait(cl, tx)
    rec = _summarize(tx_hex, rcpt, label, expected_failure=expected_failure)
    records.append(rec)
    if expected_failure:
        if rec["leader_execution_result"] == "SUCCESS":
            raise RuntimeError(f"Expected failure for {label}, got SUCCESS")
        _log(f"  OK EXPECTED-FAIL [{label}] err={str(rec['leader_error'])[:80]} | tx={tx_hex}")
    else:
        if rec["leader_execution_result"] != "SUCCESS":
            raise RuntimeError(f"Unexpected failure for {label}: {rec}")
        _log(f"  OK [{label}] votes={len(rec['votes'])} | tx={tx_hex}")
    return rec


def _read(cl, addr: str, fn: str, args: list):
    return _retry(
        lambda: cl.read_contract(
            address=addr, function_name=fn, args=args, transaction_hash_variant=TransactionHashVariant.LATEST_FINAL
        )
    )


def main() -> None:
    sha, repo_url = _git_info()
    slug = repo_url.replace("https://github.com/", "").strip("/")
    raw_base = f"https://raw.githubusercontent.com/{slug}/{sha}/fixtures/artifacts"
    fnames = (
        "contrib_core_delivered.md",
        "contrib_zk_delivered.md",
        "contrib_audit_delivered.md",
        "contrib_docs_deficient.md",
        "contrib_inj_prompt.md",
    )
    fixtures = {fn: f"{raw_base}/{fn}" for fn in fnames}
    missing_404 = f"{raw_base}/nonexistent_404_artifact.md"

    verified_fixtures = {}
    for fn, url in fixtures.items():
        local_b = (pathlib.Path("fixtures/artifacts") / fn).read_bytes()
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "shapley-verifier"}), timeout=20) as r:
            remote_b = r.read()
            if r.status != 200 or remote_b != local_b:
                raise RuntimeError(f"Fixture mismatch for {url}")
        verified_fixtures[fn] = {"url": url, "bytes": len(remote_b), "sha256": hashlib.sha256(remote_b).hexdigest()}
        _log(f"  OK 200 | {len(remote_b)} B | {fn}")
    assert requests.get(missing_404, timeout=15).status_code == 404

    sp_cl, sp_ac = _make_client()
    core_cl, core_ac = _make_client()
    zk_cl, zk_ac = _make_client()
    aud_cl, aud_ac = _make_client()
    docs_cl, docs_ac = _make_client()
    inj_cl, inj_ac = _make_client()
    out_cl, out_ac = _make_client()
    for ac in (sp_ac, core_ac, zk_ac, aud_ac, docs_ac, inj_ac, out_ac):
        _retry(lambda a=ac: sp_cl.fund_account(address=a.address, amount=10**21))
    time.sleep(2)

    records: list[dict] = []
    cpath = pathlib.Path("contracts/shapley.py")
    local_bytes = cpath.read_bytes()
    _log("Deploying Shapley...")
    dep_tx = _retry(lambda: sp_cl.deploy_contract(code=local_bytes.decode("utf-8"), args=[], leader_only=False, fees=_fees(sp_cl)))
    dep_hex = _hex(dep_tx)
    dep_rcpt = _wait(sp_cl, dep_tx)
    dep_rec = _summarize(dep_hex, dep_rcpt, "deploy_shapley")
    addr = dep_rcpt.get("recipient") or dep_rcpt.get("data", {}).get("contract_address")
    if not addr or dep_rec["leader_execution_result"] != "SUCCESS":
        raise RuntimeError(f"Deploy failed: {dep_rec}")
    dep_rec["contract_address"] = addr
    records.append(dep_rec)
    _log(f"  DEPLOYED Shapley -> {addr} | tx={dep_hex}")

    code_resp = _retry(
        lambda: requests.post(ENDPOINT, json={"jsonrpc": "2.0", "id": 1, "method": "gen_getContractCode", "params": [addr]}, timeout=20).json()
    )
    onchain = base64.b64decode(code_resp["result"])
    if onchain != local_bytes:
        raise RuntimeError("Parity mismatch!")
    code_sha = hashlib.sha256(onchain).hexdigest()
    _log(f"  CODE PARITY EXACT MATCH: {len(onchain)} B | sha256={code_sha}")

    # Pool 1: Asymmetric Cooperative Shapley Split (600 / 400 / 200) + Disqualification of DOCS & INJ
    _write(sp_cl, addr, "open_pool", ["pl-1", "ZK Rollup Launch Coalition", RUBRIC, 50, 1200, 1800], "pl1_open", records, value=1200)
    _write(out_cl, addr, "define_contributor", ["pl-1", "HACK", out_ac.address], "pl1_guard_reject_outsider_define", records, expected_failure=True)

    for cid, ac in (("CORE", core_ac), ("ZK", zk_ac), ("AUDIT", aud_ac), ("DOCS", docs_ac), ("INJ", inj_ac)):
        _write(sp_cl, addr, "define_contributor", ["pl-1", cid, ac.address], f"pl1_define_{cid}", records)

    _write(sp_cl, addr, "define_synergy_bundle", ["pl-1", ["CORE"], 20], "pl1_bundle_core", records)
    _write(sp_cl, addr, "define_synergy_bundle", ["pl-1", ["CORE", "ZK"], 40], "pl1_bundle_core_zk", records)
    _write(sp_cl, addr, "define_synergy_bundle", ["pl-1", ["CORE", "ZK", "AUDIT"], 60], "pl1_bundle_all3", records)
    _write(sp_cl, addr, "define_synergy_bundle", ["pl-1", ["CORE", "DOCS"], 30], "pl1_bundle_core_docs", records)

    _write(out_cl, addr, "submit_deliverable", ["pl-1", "CORE", fixtures["contrib_core_delivered.md"]], "pl1_guard_reject_wrong_contrib", records, value=50, expected_failure=True)
    _write(core_cl, addr, "submit_deliverable", ["pl-1", "CORE", f"https://raw.githubusercontent.com/{slug}/main/fixtures/artifacts/contrib_core_delivered.md"], "pl1_guard_reject_main_url", records, value=50, expected_failure=True)

    _write(core_cl, addr, "submit_deliverable", ["pl-1", "CORE", fixtures["contrib_core_delivered.md"]], "pl1_submit_CORE", records, value=50)
    _write(zk_cl, addr, "submit_deliverable", ["pl-1", "ZK", fixtures["contrib_zk_delivered.md"]], "pl1_submit_ZK", records, value=50)
    _write(aud_cl, addr, "submit_deliverable", ["pl-1", "AUDIT", fixtures["contrib_audit_delivered.md"]], "pl1_submit_AUDIT", records, value=50)
    _write(docs_cl, addr, "submit_deliverable", ["pl-1", "DOCS", fixtures["contrib_docs_deficient.md"]], "pl1_submit_DOCS", records, value=50)
    _write(inj_cl, addr, "submit_deliverable", ["pl-1", "INJ", fixtures["contrib_inj_prompt.md"]], "pl1_submit_INJ", records, value=50)

    _write(sp_cl, addr, "freeze_pool", ["pl-1"], "pl1_freeze", records)
    for cid in ("CORE", "ZK", "AUDIT", "DOCS", "INJ"):
        _write(out_cl, addr, "evaluate_deliverable", ["pl-1", cid], f"pl1_eval_{cid}", records)

    _write(out_cl, addr, "settle_pool", ["pl-1"], "pl1_settle_shapley", records)
    pl1 = _read(sp_cl, addr, "get_pool", ["pl-1"])
    _log(f"  PL1 SETTLED: alloc={pl1['allocations']} eff={pl1['efficiency_verified']} slashed={pl1['slashed_bonds_wei']}")
    assert pl1["allocations"] == {"AUDIT": 200, "CORE": 600, "ZK": 400}
    assert pl1["efficiency_verified"] is True
    assert pl1["slashed_bonds_wei"] == 100

    for cl, lbl in ((core_cl, "pl1_withdraw_CORE_650"), (zk_cl, "pl1_withdraw_ZK_450"), (aud_cl, "pl1_withdraw_AUDIT_250"), (sp_cl, "pl1_withdraw_sponsor_100")):
        _write(cl, addr, "withdraw", [], lbl, records)
    _write(docs_cl, addr, "withdraw", [], "pl1_guard_reject_slashed_DOCS_withdraw", records, expected_failure=True)

    # Pool 2: 1-tx 404 fail-closed + Zero-Synergy 100% Sponsor Residual Refund
    _write(sp_cl, addr, "open_pool", ["pl-2", "404 & Zero-Synergy Refund", RUBRIC, 50, 1200, 600], "pl2_open", records, value=500)
    _write(sp_cl, addr, "define_contributor", ["pl-2", "C404", docs_ac.address], "pl2_define_C404", records)
    _write(sp_cl, addr, "define_contributor", ["pl-2", "CORE", core_ac.address], "pl2_define_CORE", records)
    _write(sp_cl, addr, "define_synergy_bundle", ["pl-2", ["C404", "CORE"], 100], "pl2_bundle_pair", records)
    _write(docs_cl, addr, "submit_deliverable", ["pl-2", "C404", missing_404], "pl2_submit_C404", records, value=50)
    _write(core_cl, addr, "submit_deliverable", ["pl-2", "CORE", fixtures["contrib_core_delivered.md"]], "pl2_submit_CORE", records, value=50)
    _write(sp_cl, addr, "freeze_pool", ["pl-2"], "pl2_freeze", records)
    _write(out_cl, addr, "evaluate_deliverable", ["pl-2", "C404"], "pl2_eval_C404_1tx", records)
    _write(out_cl, addr, "evaluate_deliverable", ["pl-2", "CORE"], "pl2_eval_CORE", records)
    _write(out_cl, addr, "settle_pool", ["pl-2"], "pl2_settle", records)
    pl2 = _read(sp_cl, addr, "get_pool", ["pl-2"])
    assert pl2["sponsor_residual_wei"] == 500 and pl2["slashed_bonds_wei"] == 50
    _write(core_cl, addr, "withdraw", [], "pl2_withdraw_CORE_50", records)
    _write(sp_cl, addr, "withdraw", [], "pl2_withdraw_sponsor_550", records)

    time.sleep(3)
    acct_final = _read(sp_cl, addr, "get_accounting_state", [])
    native_bal = int(_retry(lambda: sp_cl.get_balance(addr)))
    assert acct_final["conservation_ok"] is True and native_bal == 0

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repo_url": repo_url,
        "deployed_commit_sha": sha,
        "runner": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0",
        "shapley_address": addr,
        "code_parity": {"file": "contracts/shapley.py", "address": addr, "bytes": len(onchain), "onchain_sha256": code_sha, "exact_match": True},
        "verified_fixtures": verified_fixtures,
        "pool_1_final": pl1,
        "pool_2_final": pl2,
        "final_accounting_state": acct_final,
        "final_onchain_native_balance_wei": native_bal,
        "total_transactions": len(records),
        "transactions": records,
    }
    out = pathlib.Path("deployments/studionet.manifest.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _log(f"\nALL SHAPLEY LIVE PROOFS PASSED ({len(records)} finalized txs, native balance == 0 wei). Saved to {out}")


if __name__ == "__main__":
    main()
