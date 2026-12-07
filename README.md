# Shapley — Evidence-Weighted Cooperative Shapley-Value Revenue Attribution

**Shapley** is a GenLayer Intelligent Contract (`GenVM v0.4.0`) that combines **Equivalence Principle** verification of engineering deliverable artifacts with **exact integer cooperative game theory (Shapley Value over synergy bundles)** and bonded native-token escrow.

A sponsor funds a prize pool, defines sponsor-authorized contributor slots, and declares non-negative synergy bundles (superadditive coalition values). Contributors submit pinned `raw.githubusercontent.com` artifact URLs with bonds. GenLayer validators independently fetch each artifact and reach consensus on `DELIVERED`, `DEFICIENT`, `UNCLEAR`, or `FETCH_FAILED`. Only `DELIVERED` contributors activate their synergy bundles; exact integer Shapley values (`efficiency_verified: true`, zero floats, zero-dust largest-remainder rounding) split the prize pool proportionally while slashing deficient/prompt-injection/unreachable bonds to the sponsor.

## Live GenLayer StudioNet Deployment & Proofs

| Field | Value |
| --- | --- |
| **Network** | GenLayer StudioNet (`https://studio.genlayer.com/api`) |
| **Contract Address** | `0x395F0cb5fFBfd2f2470eC4fC450cA94C0D85e780` |
| **Deploy Transaction** | `0x6d8f9ca626dfd64b8d7d34294c1fa3abb82d97d0fdf68d07e2dbd1c65f1be928` |
| **Deployed Commit SHA** | `adf21d63e56283bfe0db2534dcd3a037f86bf170` |
| **Source Code Parity** | **Exact Byte Match** (`42,654 B`, `sha256: 0c29f9735ceed929c1ebfe64e996d3056884d9116c40aaf27cfe7ef9327bc748`) |
| **Finalized Proof Txs** | **43** (including expected-fail guard checks, all 5/5 validator consensus) |
| **Residual Native Balance** | `0 wei` (`conservation_ok: true`) |

Full deployment manifest with every transaction hash and on-chain state snapshot: [`deployments/studionet.manifest.json`](deployments/studionet.manifest.json).

### Live Proof Summary
1. **Pool `pl-1` (ZK Rollup Launch Coalition — Exact Shapley Split)**:
   - Funded with `1,200 wei` + `5 x 50 wei` contributor bonds (`CORE`, `ZK`, `AUDIT`, `DOCS`, `INJ`).
   - Synergy bundles: `{CORE}: 20`, `{CORE, ZK}: 40`, `{CORE, ZK, AUDIT}: 60`, `{CORE, DOCS}: 30`.
   - Equivalence Principle consensus verified `CORE`, `ZK`, `AUDIT` (`DELIVERED`) and rejected `DOCS` (`DEFICIENT`) and `INJ` (`UNCLEAR`), deactivating `{CORE, DOCS}` and slashing `100 wei` in bonds to the sponsor.
   - `settle_pool('pl-1')` computed exact scaled Shapley values `{'CORE': 360, 'ZK': 240, 'AUDIT': 120}` -> exact payouts `{'CORE': 600, 'ZK': 400, 'AUDIT': 200}` (`efficiency_verified: true`, `0 wei` dust).
2. **Pool `pl-2` (1-Tx HTTP 404 Fail-Closure + Zero-Synergy Refund)**:
   - Joint bundle `{C404, CORE}: 100` required both contributors; `C404` failed in 1 tx (`HTTP 404 -> FETCH_FAILED`, bond slashed), leaving zero active synergy so `CORE` received its `50 wei` bond back honestly and the sponsor reclaimed `500 wei` pool + `50 wei` slashed bond = `550 wei`.
3. **Security Guards Proven On-Chain**:
   - Outsider `define_contributor` rejected (`Only sponsor can define contributor slots`).
   - Wrong caller `submit_deliverable` rejected (`Only the sponsor-designated contributor can submit this deliverable`).
   - Unpinned `main` branch URL rejected (`40-hex commit SHA` required).
   - Slashed contributor `withdraw()` rejected (`No withdrawable balance available`).

## Contract Architecture (`contracts/shapley.py`)

- **13 Public Methods** (`9` write, `4` view):
  - Write: `open_pool` (payable), `define_contributor`, `define_synergy_bundle`, `submit_deliverable` (payable), `freeze_pool`, `evaluate_deliverable`, `settle_pool`, `expire_pool`, `withdraw`
  - View: `get_pool`, `get_contributor`, `get_withdrawable_balance`, `get_accounting_state`
- **Equivalence Principle Security**:
  - Pinned `raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/...` URL validation.
  - Prompt-injection fencing (`<UNTRUSTED_ARTIFACT>` / `<DELIVERABLE_RUBRIC>` tag escaping) and grounded `verbatim_quote` verification inside `gl.vm.run_nondet`.
  - Strict `CORE_ENVELOPE_KEYS` equality between leader and validators; `[TRANSIENT]` prefix retry on HTTP 5xx/network/LLM errors; 1-tx permanent `FETCH_FAILED` closure on 404/401/403/oversize.
- **Escrow & Liveness Guarantees**:
  - Per-sponsor active cap (`MAX_ACTIVE_POOLS_PER_SPONSOR = 4`), `EXPIRY_GRACE_SEC = 300`, honest bond refunds for unevaluated `PENDING` deliverables on expiry, slash-preserving expiry, CEI `withdraw()`, and strict global wei conservation.

## Local Verification

```bash
genvm-lint check contracts/shapley.py
genvm-lint typecheck contracts/shapley.py
pytest tests/direct -v
```
