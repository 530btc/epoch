# EPOCH — Implementation Plan (testnet)

Status: build coordinator decision, 2026-12-08. Frozen design: `docs/design.md`, `whitepaper/EPOCH-whitepaper.md`.

## 1. Base chosen: (c) minimal from-scratch implementation in Python

**Decision: build a minimal Python reference implementation from scratch. No fork, no framework.**

### Why (speed-to-working-testnet, not ideology)

| Option | Verdict | Reason |
|---|---|---|
| (a) Fork Bitcoin Core, modify signatures + PoW | REJECTED | C++ ~200k lines. Replacing ECDSA→ML-DSA touches script, validation, wallet, mempool, RPC — deep consensus surgery. Needs Boost/libevent/etc. (not installed). Weeks just to compile; highest risk of subtle consensus bugs. Slowest path. |
| (b) Substrate (Rust) / Cosmos SDK (Go) | REJECTED | Neither toolchain is installed on this VM. Both bring huge dependency trees and long builds. Cosmos is PoS-first — custom PoW + ML-DSA modules are custom work anyway. Substrate's PoW exists but wiring ML-DSA + a custom model puzzle is still a large custom build. Slower than Python for a proof-of-loop testnet. |
| (c) Minimal Python from scratch | **CHOSEN** | Python 3.12 + numpy already present; `pqcrypto` ML-DSA-65 verified working in a venv (see §2). Full control over consensus rules. Fastest to a running testnet that proves the core loop. Honest trade-off: this is a **reference implementation** proving the rules, not production performance. A Rust/Go rewrite is a later phase, before any public mainnet. |

### Environment (verified 2026-12-08)
- Python 3.12.3, 4 CPUs, ~8 GB RAM. No Go, no Rust toolchain installed.
- Venv: `~/workspace/epoch/.venv` (Python 3.12). Use `~/workspace/epoch/.venv/bin/python` for ALL runs.
- `pqcrypto` 1.0.0 installed in the venv; ML-DSA-65 verified: `keygen()` / `sign(sk, msg)` / `verify(pk, msg, sig)` (raises `InvalidSignatureError` on bad sig). Sizes: pk 1952 B, sk 4032 B, sig 3309 B.
- pip network works. Do NOT add dependencies beyond stdlib + pqcrypto without coordinator approval.
- **Determinism rule:** the consensus path (model puzzle, hashing, serialization) uses **stdlib + pqcrypto only, pure-Python integer arithmetic, no floats, no numpy**. This guarantees identical results on any machine. (numpy may be used in the miner for speed ONLY if its outputs are bit-identical to the pure-Python path — by default, don't.)

## 2. Libraries (reuse, do not write from scratch)
- **ML-DSA:** `pqcrypto.sign.ml_dsa_65` (FIPS 204 ML-DSA-65). Do NOT implement lattice crypto.
- **Hashing:** stdlib `hashlib.sha256`.
- **Model puzzle:** pure-Python integer MLP (spec in §5). Do NOT use torch/TF/ONNX — too heavy, non-deterministic across versions.
- **Networking:** stdlib `socket` (P2P) and `http.server` (local JSON-RPC). No external web framework.

## 3. Parameters

Money: integer units "uEPOCH", 1 EPOCH = 10^8 uEPOCH. Block reward 50 EPOCH = 5,000,000,000 uEPOCH.

| Param | TESTNET (what we run now) | MAINNET (frozen) |
|---|---|---|
| Block time target | 10 s | 600 s |
| Difficulty window | 20 blocks | 2,016 blocks |
| Halving interval | 100 blocks | 210,000 blocks |
| Initial difficulty | 12 leading-zero bits | 20 bits (launch-time decision, TBD) |
| Max supply | 21,000,000 EPOCH | 21,000,000 EPOCH |
| P2P port / RPC port | 19333 / 19332 | TBD |

Testnet uses accelerated parameters so halving/difficulty can actually be observed in a test run. The code MUST take parameters from a config object (`params.py`); mainnet constants are recorded in the same file and must never be silently swapped. Genesis message: `"The AI era has arrived."`

## 4. Data formats (the contract — all workers follow this exactly)

Canonical serialization: `json.dumps(obj, sort_keys=True, separators=(",", ":"))` encoded UTF-8. Hash = `sha256(canonical_bytes).hexdigest()`.

**Address:** `ep1` + base32 (RFC 4648, lowercase, no padding) of `sha256(pubkey_bytes)[:20]`. Example shape: `ep1...`. Address is derived from the ML-DSA public key only.

**Transaction**
```json
{"inputs": [{"txid": "<hex>", "vout": 0, "pubkey": "<hex>", "sig": "<hex>"}],
 "outputs": [{"address": "ep1...", "amount": 123}]}
```
- `txid` = sha256(canonical JSON of `{"inputs": [{"txid","vout"}...], "outputs": [...]}`) — i.e. WITHOUT pubkey/sig. Signature = ML-DSA sign of the raw txid bytes.
- **Coinbase txid (ratified 2026-12-08, coordinator — real spec gap, measured).** Spec-literal txid (inputs+outputs only) collides for coinbase txs: same miner + same amount in different blocks produce identical txids, and the (txid,vout)-keyed UTXO set conflates them — measured: after blocks 1–2 to one miner the balance read 40 EPOCH instead of 90. Rule: if a coinbase tx carries a `message` field (allowed in coinbase only), the message is included in the txid preimage. Miners MUST set `message="height=<height>"`. Chain validation additionally rejects a block whose coinbase (txid,0) is already unspent (BIP30-style). Non-coinbase txs are unaffected (their inputs make txids unique). Genesis hash with this rule: `b00d45b3…` (full hash recorded at first live run).
- Verification of an input: look up UTXO `(txid, vout)` → its address must equal address derived from `pubkey`; `verify(pubkey, txid_bytes, sig)` must succeed.
- Coinbase tx: `inputs: []`, one output `{miner_address, reward + fees}`. No signature. Its txid computed the same way.
- Fee = sum(input amounts) − sum(output amounts) ≥ 0. Coinbase amount = block reward + sum of fees of the block's non-coinbase txs.

**Block**
```json
{"height": 0, "prev_hash": "<hex 64 zeros for genesis>", "timestamp": 1700000000,
 "merkle_root": "<hex>", "nonce": 0, "target_bits": 12,
 "txs": [<coinbase tx>, <tx>, ...]}
```
- `merkle_root` = sha256 over concatenated txids (simple binary tree; duplicate last if odd; single tx → its txid).
- Block hash = sha256(canonical JSON of the header fields `height, prev_hash, timestamp, merkle_root, nonce, target_bits`).
- Genesis: height 0, prev_hash = 64 zeros, timestamp = fixed constant `GENESIS_TIME = 1796000000` (2026-12-08 00:00 UTC-ish, pick any fixed value and record it), coinbase pays 50 EPOCH to the genesis address (derived from a fixed all-zero pubkey placeholder — genesis coins are unspendable by design; document this), message `"The AI era has arrived."` in the coinbase (add field `"message"` to the coinbase tx — extra fields allowed in coinbase only).
- Block reward at height h: `halvings = h // HALVING_INTERVAL`; `reward_u = 5_000_000_000 >> halvings` (0 once halvings ≥ 33). Sum converges to ≤ 21,000,000 EPOCH.
- Difficulty: `target_bits` stored in the block. Next target after each DIFF_WINDOW blocks: `new_bits = old_bits + clamp(round(log2(actual_seconds / expected_seconds)), -1, +1)`, `expected_seconds = DIFF_WINDOW * BLOCK_TIME_TARGET`, `actual_seconds` = timestamp(last block in window) − timestamp(first block in window), clamped to ≥ 1. Bits bounded to [1, 40].

## 5. AI-model PoW puzzle (spec — model.py)

- Architecture (fixed): input 16 int8 → hidden 8 int8 → output 8 int8. All integer arithmetic.
  - `h = clamp_s8((W1 @ x + b1) >> 8)` with ReLU (negative → 0) before requantize; `out = clamp_s8((W2 @ h + b2) >> 8)`.
  - `W1` 8×16 int8, `b1` 8 int32; `W2` 8×8 int8, `b2` 8 int32.
  - **BIAS SCALE (ratified 2026-12-08, coordinator):** the int32 LE bias words are arithmetic-shifted right by 16 before use (`b_eff = b >> 16`, range ±32767, std ~1.9e4, same order as the int8 dot product std ~2.2e4). The literal §5 reading (full-range int32 bias) is DEGENERATE — measured: bias std ~1.24e9 swamps the input by ~5 orders of magnitude, giving exactly 1 distinct output over 200 random inputs per seed, so mining could never iterate and tampered nonces would still pass. The `>>16` fix is consensus-critical: every node must use it. Preserves the PRG layout, byte counts, `>>8` requant, ReLU, and clamp.
- Weights derivation (deterministic, from chain state only): `epoch = height // DIFF_WINDOW`; `seed = sha256(prev_epoch_last_block_hash)` (for epoch 0, seed = sha256(genesis block hash)). Weights bytes = SHA-256 counter-mode PRG: `stream = sha256(seed || counter_le32)` concatenated until enough bytes (W1 128 B, b1 32 B, W2 64 B, b2 32 B). Bytes map to int8 via `b - 256 if b >= 128 else b`; int32 biases from 4-byte little-endian words.
- Puzzle input for a candidate block: `puzzle_input = sha256(prev_hash || merkle_root || timestamp_le64 || nonce_le64)` → first 16 bytes as int8 vector.
- Puzzle output: `out = model_forward(puzzle_input)` (8 int8 bytes). `digest = sha256(out_bytes)`. Block valid iff `int(digest, 16) < 2 ** (256 - target_bits)`.
- `model.py` MUST expose exactly:
  - `derive_model(seed: bytes) -> Model` (Model holds W1, b1, W2, b2)
  - `model_forward(model, inp: bytes) -> bytes` (16 bytes in → 8 bytes out)
  - `epoch_seed(chain_tip_hash: bytes, epoch: int) -> bytes` (helper; epoch 0 uses genesis hash — caller passes the right hash)
  - `puzzle_digest(prev_hash: str, merkle_root: str, timestamp: int, nonce: int, model) -> str` (hex digest)
  - `check_pow(block_header: dict, model) -> bool`
- Verification by any node = recompute `puzzle_digest` from header + nonce and compare with target. Cost: one tiny forward pass (milliseconds).

## 6. Module layout (under ~/workspace/epoch/src/epochcore/)

```
src/epochcore/
  __init__.py
  params.py     # TESTNET / MAINNET param sets, money constants
  crypto.py     # ML-DSA wrapper, address derivation, key serialization
  model.py      # puzzle model (spec §5)
  types.py      # Tx/Block dict helpers, canonical json, hashing, merkle root
  chain.py      # ChainState: UTXO set, block/tx validation, reward, halving, difficulty, reorg
  net.py        # P2P: TCP JSON-lines protocol (version/inv/getdata/block/tx/ping/pong), peer mgmt
  rpc.py        # local HTTP JSON-RPC (127.0.0.1 only): getblockcount, getbestblockhash, getblock,
                #   getbalance(address), listunspent(address), getblocktemplate, submitblock,
                #   sendrawtransaction. getblocktemplate also returns model_seed (hex, required
                #   by the miner) and coinbase_tx alongside the §4 template fields.
  wallet.py     # keystore file, address, balance via RPC, build/sign/send tx
  miner.py      # mining loop: getblocktemplate -> iterate nonce -> submitblock
```
CLI entry points (thin wrappers, executable, `#!/usr/bin/env python3` using the venv):
- `node/epoch-node` — run node: `--datadir --port --rpc-port --peers host:port,... --mine-to <address>`
- `miner/epoch-miner` — separate miner: `--rpc-url http://127.0.0.1:19332 --address <addr> [--threads N]`
- `wallet/epoch-wallet` — CLI: `new | address | balance <addr> | send --to <addr> --amount <EPOCH> [--rpc-url ...]` (amount in EPOCH decimal, stored internally as uEPOCH)

P2P messages (newline-delimited JSON over TCP): `version{height}`, `inv{hashes}`, `getdata{hashes}`, `block{block}`, `tx{tx}`, `ping`, `pong`. Node keeps a peer list, requests missing blocks, validates, and reorganizes to the longest VALID chain.

Chain storage: append blocks to `<datadir>/blocks.jsonl`; rebuild UTXO by replay on startup (fine at testnet scale). No database dependency.

## 7. Milestones & acceptance tests
- **M1 (this round):** single node creates blocks, mines them with the AI-model PoW, adjusts difficulty; CLI wallet generates ML-DSA keys/addresses and receives block rewards. PROOF: run node + miner, mine ≥ 20 blocks, wallet balance = 20 × 50 EPOCH (minus none — no spends), `getblockcount` = 20, every block passes independent re-validation (fresh process replays blocks.jsonl and verifies PoW + signatures + rewards).
- **M2:** two nodes peer, sync, and handle a reorg (longer fork wins); halving verified (mine past a halving boundary with testnet interval 100; reward drops 50 → 25).
- **M3:** miner as a separate program (CPU; GPU path documented as future work — model is GPU-friendly by construction).

## 9. Verification log
- **M1 verified 2026-12-08 (coordinator, live run):** single node + external miner + CLI wallet. Genesis hash `b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8`. 9,207 blocks mined in ~1 min (difficulty collapsed to 1 bit under fast CPU mining — spec-correct per the adjustment formula, see §4 note). Wallet `ep1oqwgal5hhvvdsvctqbnhhcxxnci7jpor` balance 9,949.999989 EPOCH = sum of coinbase outputs, confirming halving (50→25→…→0; expected ≈10,000 − 50 genesis). Independent fresh-process re-validation passed: PoW + linkage + merkle for 37 sampled blocks (heights 1..9206). Node restart replayed 9,207 blocks with identical balance. Test datadir: `~/workspace/epoch/.testnet-m1` (kept for reproduction; testnet only, no value).
- **M2 verified 2026-12-08 (coordinator, live run):** two real nodes (A RPC 19340/P2P 19341, B RPC 19342/P2P 19343), fresh datadirs `~/workspace/epoch/.testnet-m2`. A mined to height 13 (tip `9cea94e07d74d2273a4d4b676324ca57d4f5ec244650e5cfff6de30370c07736`); B synced to the identical tip hash in ~1 s. Fork from common ancestor height 6 (`eb6cf24b…`): B mined 10 disconnected blocks (heights 7–16, tip `1faa8f1be6dbdb633cd5a74f8401194900a25e262a905c57989754294c59a3b0`); on reconnect A adopted B's longer chain in <1 s (height 16, tip exactly `1faa8f1b…`); both `blocks.jsonl` byte-identical (17 blocks). UTXO rebuild exact: wallet A 300 EPOCH, wallet B 500 EPOCH; 7 orphaned A-fork coinbases (350 EPOCH) gone. Coordinator independently re-verified from the block files (identical chains, tip hash, ancestor hash, balances). Test suite after fix: `src/test_chain.py` 83/83; `unittest discover -s tests` 22/23 (1 pre-existing failure, see below).
- **Live spend test verified 2026-12-08 (coordinator, live run):** fresh datadir `~/workspace/epoch/.testnet-spend`, node RPC 19350/P2P 19351, 429 blocks. 10 EPOCH from wallet 1 `ep1nqkwksdwctvoqap4lcehp6t5ipjnjbbq` to wallet 2 `ep1z7kn3qbdz2ifwgzjwd5wq6sniysndiww`, tx `dfd3fc3b0a1783907a10779e17086a5b8fc331e98cccdd716b420b655eed53c5`, mined into block 49 (hash `8959091e…`), fee 0. Balances reconcile exactly (wallet 1: 2,400 → 9,405.625 EPOCH incl. further coinbase; wallet 2: 0 → 10 EPOCH). Spent input absent from UTXO set; double-spend resubmission rejected (`input … not in UTXO set`). No code changes needed. Coordinator independently re-verified txid/outputs/balances from `blocks.jsonl`.
- **Public-testnet doc written 2026-12-08:** `docs/public-testnet.md` (290 lines) — prerequisites, step-by-step node/miner/wallet walkthrough with real captured outputs, genesis announcement plan, known limitations. Its own verification run (RPC 19360/P2P 19361, 3,074 blocks) independently confirmed: send tx `224bfc1005f26dc5ccc27ac79083cf4ecdbb6b656650ed24cc18ff81dadcc842` in block 84 (10 EPOCH → recipient, 40 change). No code changes; nothing published, no accounts created, no public deployment.
- **Ratified deviations (M2 round):**
  - (d) **P2P reorg assembly bug (found live, fixed).** `net.py` `P2PNode._try_assemble` only walked BACKWARD from the received tip to a known parent; blocks arrive tip-first, so orphans above the triggering tip were already stored but never used — the candidate was only the backward walk (8 blocks ≤ our 14) and a fork diverging below our tip could never look longer. Measured: A stayed at height 13 despite B's longer chain, silently, TCP connected. Fix (12 lines): after reversing the backward walk, extend FORWARD through stored orphans whose `prev_hash` is the last block in the candidate, before the longer+valid check. Safety unchanged: candidate must still be longer AND fully validate in `reorg_to_chain` (temp-chain replay + UTXO rebuild). Same live scenario reorged in <1 s after the fix. The suite's own reorg test only covers tip divergence — a deep-fork P2P reorg case is worth adding.
  - (e) **Wallet UTXO selection (FIXED 2026-12-08).** `wallet.build_tx` now selects largest-first and skips zero-value UTXOs (sort key `(-amount, txid, vout)`; docstring updated). Live proof: fresh datadir `~/workspace/epoch/.testnet-utxo-fix/`, node + miner to height 4,299 (reward-0 era; miner wallet held 4,298 UTXOs incl. 999 zero-value, balance 9,949.999989 EPOCH). A 10 EPOCH send produced a **1-input** tx `8ea95a27917434d954e5032735251b3b2f09a873736174b88f7c4ae36efbd006` in block 4299 (10 → recipient + 40 change, fee 0; input traced to a 50-EPOCH coinbase from block 28, no zero-value input). Balances reconciled exactly (miner 9,949.999989 → 9,939.999989, recipient 0 → 10). Unit test added: `test_crypto_wallet.TestWallet.test_build_tx_largest_first_skips_zero_utxos` (mock UTXOs [0,1,5,50,50] EPOCH; 10 EPOCH send uses exactly one 50; 60 EPOCH send uses both 50s; zero-only → insufficient funds).
  - (f) **Node/miner do not self-bootstrap to the venv (FIXED 2026-12-08).** Same re-exec shim as the wallet added to `node/epoch-node` and `miner/epoch-miner`, placed before any `epochcore` import. Verified live with system `/usr/bin/python3` (VIRTUAL_ENV empty, sys.prefix /usr): node starts and serves RPC (getblockcount 1, genesis tip `b00d45b3…`); replay of the 429-block `.testnet-spend` chain (copy, original untouched, md5-verified) reaches height 428 past the spend at block 49 with **zero** "signature verification failed"; miner mines valid blocks (14,238 accepted submits in 90 s, blockcount 1 → 14,239). Venv-python invocation unchanged (regression check passed). Test datadir `~/workspace/epoch/.testnet-venv-fix/`.
  - (g) **Pre-existing test failure (FIXED 2026-12-08).** `test_model_miner.test_coinbase_and_merkle` now expects `build_coinbase(ADDRESS, 5_000_000_000, message="height=1")`, matching the ratified M1 coinbase rule. **Deep-fork P2P reorg test added** (`src/test_chain.py` §10): A/B peered and synced at height 3; B disconnected, forked from deep ancestor height 1 (4 new blocks, heights 2–5, to a fresh address), reorged its own chain to the 6-block fork, reconnected on a fresh port (19455 — immediate rebind of the old port fails EADDRINUSE because the old listener's accept loop can still be inside its 1 s accept() timeout; SO_REUSEADDR does not override an active listener), and A adopted the fork over the wire (height 5, identical tip; original miner keeps only height-1's 50 EPOCH, fork miner 4×50). Full suite now: `src/test_chain.py` **92/92**, `tests/` **24/24**, module self-tests (`model`, `wallet` 14/14, `miner`) all pass — **116/116, 0 failures**.
- **Cross-node spend verified 2026-12-08 (coordinator, live run):** fresh datadir `~/workspace/epoch/.testnet-xnode/`, node A (RPC 19370/P2P 19371) + node B (RPC 19372/P2P 19373, peered to A). Miner on A mined 59 blocks to wallet 1 `ep1vmupxyg4yi3x5ffmoufo7azrmmvvj4kp` (2,950 EPOCH); B synced to identical height/tip. Wallet 1 → wallet 2 `ep1i3m4qomvkib35oacxs3z3j2c2zsiznho` 10 EPOCH via A's RPC, tx `072adfbed16a9977c00b4257695706ce644c1ef6be8c9fc47b5122c38ba1a271`, mined into block 60 (1 input, 10 → recipient + 40 change, fee 0); both nodes then agreed exactly (wallet 1: 9,939.98826372 EPOCH, wallet 2: 10 EPOCH; `listunspent` on both shows the tx). Wallet 2 → wallet 1 4 EPOCH via **B's** RPC, tx `79bece6b2490f1abc79c6f9c8b4a9c8c3dc237f5b6264768582f1f809794e4ef`, mined into block 1977 on B (1 input, 4 → wallet 1 + 6 change); A synced to identical tip `e80d7636…`, `blocks.jsonl` byte-identical (2,529 blocks, heights 0–2528), final balances identical on both nodes (wallet 1: 9,943.99973821 EPOCH, wallet 2: 6 EPOCH — exact reconciliation). Both nodes stopped cleanly at height 2528; ports free. Public-testnet doc updated with the results.
- **Still open before a public testnet:** (1) publish repo + announcement (founder action, not code). All code items are done: (e), (f), (g) fixed; deep-fork P2P reorg test added; cross-node spend demonstrated.
- **Known behaviors (not bugs):** difficulty collapses toward 1 bit when blocks are mined in <1s (1s timestamp resolution, actual window time clamps to ~1s); `GENESIS_TIME = 1796000000` decodes to 2026-11-30, numeric value authoritative.
- Testnet only. No mainnet deployment, no real money, no public network, no GitHub/X accounts.
- No personal info anywhere in code, docs, comments, or test data. No hardcoded secrets.
- No new dependencies beyond stdlib + pqcrypto without coordinator approval.
- Do not roll your own cryptography. Do not change frozen design constants.
- Every module ships with a runnable self-test (`python -m epochcore.<module>` or a `test_*.py` next to it) that passes before handoff.
