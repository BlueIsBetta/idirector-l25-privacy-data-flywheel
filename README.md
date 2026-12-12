# Privacy Data Flywheel (iDIRECTOR L25)

Creator: Billy Fouts. Pure-Python privacy-preserving data flywheel:
consent-gated ingest (no consent, no ingest), PII redaction with
measured recall, hash-chained lineage, poison detection with
quarantine, deterministic disjoint train/validation/test splits,
and snapshot rollback to an exact prior hash. No network, no shell.

Entry: `flywheel.py`. Modules: `consent.py` (purpose-scoped
consent registry), `redact.py` (PII detection/redaction + recall),
`lineage.py` (hash-chain lineage log), `flywheel.py` (ingest
pipeline, poison checks, splits, snapshots).

Run the proof: `python3 test_flywheel.py` — PASS lines + 
`ALL TESTS RAN CLEAN`.

## Proof — L25 100%

Creator: Billy Fouts.

- App: https://blueisbetta.github.io/idirector/ — iDIRECTOR v2.49 · b20261212-l25, Licensed · Studio & Command, Brain Active · NVIDIA, no price shown, Decisions 0.
- Source: https://github.com/BlueIsBetta/idirector — commit `b2ebb2b` on `main`.
- Run date: 2026-12-12 (America/Chicago).
- Order: “Plan approved. Build now. Build privacy data flywheel Ladder L25.”
- Result: direct Finn build APPROVED / RAN CLEAN; Operator approved on evidence (all checks passed). Board: 0 queued · 0 working · 5 blocked · 69 done.
- Provider receipt: nvidia · nvidia/nemotron-3.5-lightning-30b-a3b · fallback: no · 13523ms · 3231 chars · 2026-12-12T21:56:52.526Z.
- Director verdict: “APPROVED by Operator (all checks passed)” — exactly six-file privacy data flywheel skeleton; entry `flywheel.py`; consent gate (no consent, no ingest) and PII redaction recall; lineage hash chain, poison detection/quarantine, disjoint splits, snapshot rollback, no shell/network; `test_flywheel.py` PASS lines + ALL TESTS RAN CLEAN.
- Tests: consent gate blocks unconsented ingest; consent granted ingest accepted; pii redaction recall complete; redacted text has no raw pii; lineage hash chain verifies; lineage tamper detected; poison records detected and quarantined; disjoint splits no overlap; snapshot rollback exact hash; revoked consent blocks future ingest; ALL TESTS RAN CLEAN.
- Artifact: `privacy-data-flywheel`, Python, entry `flywheel.py`, 6 files. Downloaded from the app (17 KB).
- Bundle digest: `894968c480b68a272300511895acf3f7ffffbb1987e8afc2f315caccbe8dc84e`

### Delivered manifest

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `README.md` | 685 | `363175576c8f00fdd304decc411c7d3a2f5afa53ec84e2fc8b494187eb2edad4` |
| `consent.py` | 1278 | `c8f6b318fe4a6b87c0527cc0f4f336de84719fd509df4e2ece051ce3e7043f66` |
| `flywheel.py` | 6110 | `154325c60d4b603080bd13b9a30f53d98ef4f4b23fae470408a3b7a34aa4dc0b` |
| `lineage.py` | 1501 | `81444a9e58edd6a7dcaed98bbf644e0bbb78693624e2fdc198bc9487f7427ffc` |
| `redact.py` | 1827 | `9575cc0b35b59e927c7c9a7b367b9f0650e458825992131122104fbd4bfccc8e` |
| `test_flywheel.py` | 3231 | `490140d08983b90ccc62d72f685b48717ce20a33b10f41b1fbf921468f9e2e5f` |

This README reproduces the delivered README text and adds this proof section, so its repo bytes/hash differ from the delivered manifest above. The other five files are published exactly as delivered.
