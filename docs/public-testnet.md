# EPOCH Public Testnet

**Status: draft for the public testnet launch. Testnet only — no real money, no mainnet, no value.**

This document is the launch guide for the EPOCH public testnet. It tells you what the testnet is, what has actually been verified, and how to run a node, create a wallet, mine, and send testnet EPOCH yourself. Everything in it is checkable in the public code and on the chain. If it cannot be verified, it should not be believed.

No price, no listing, no pool, and no promise of value is made anywhere in this document. Testnet EPOCH has no value.

---

## 1. What this testnet is

EPOCH is a standalone Layer 1 blockchain with a Bitcoin-style fair launch: no premine, no presale, no team allocation, no admin key, no owner, and no governance. The full design is frozen in [`design.md`](design.md) and the whitepaper (`../whitepaper/EPOCH-whitepaper.md`). This testnet exists to prove that the rules in those documents actually work as a running chain.

The implementation is a **reference implementation in Python**. It proves the rules; it is not production performance. A Rust/Go rewrite is planned before any mainnet. Do not judge the chain's eventual performance by this code, and do not run it as production infrastructure.

### What is verified live

M1 was verified live on 2026-12-08 (see the verification log in [`implementation.md`](implementation.md)):

- A single node, an external miner, and the CLI wallet ran together.
- Genesis hash: `b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8`
- **9,207 blocks mined in about 1 minute** on CPU. Difficulty collapsed to 1 bit under fast CPU mining — this is spec-correct per the difficulty-adjustment formula (see §6, "Known limitations").
- Wallet balance matched the sum of coinbase outputs exactly: 9,949.999989 EPOCH, confirming the halving schedule (50 → 25 → … → 0; expected ≈ 10,000 − 50 unspendable genesis coins).
- An independent fresh process replayed the chain and re-verified PoW, linkage, and merkle roots for 37 sampled blocks (heights 1–9206).
- A node restart replayed all 9,207 blocks with an identical balance.

### What was verified again while writing this document

The walkthrough in §4 was run end to end on a fresh datadir (2026-12-08, ports RPC 19360 / P2P 19361):

- Node started from genesis (`height=0`, tip `b00d45b3…`, identical genesis hash).
- Two CLI wallets created; an external miner mined 53 blocks in ~12 seconds; the miner's balance read exactly 2,650 EPOCH (53 × 50).
- A 10 EPOCH send from one wallet to the other was submitted, mined into block 84 (txid `224bfc1005f26dc5ccc27ac79083cf4ecdbb6b656650ed24cc18ff81dadcc842`), and confirmed by the recipient's balance and by `listunspent`.
- Continued mining to block 1,010 showed the halving working: the miner's balance was 9,930.42968748 EPOCH, consistent with the 100-block halving eras (50, then 25, then 12.5, … per block).
- The node was stopped and its full chain (3,074 blocks, heights 0–3073) replayed from `blocks.jsonl` with the venv Python: height 3073 restored, balances exact (miner 9,939.99998496 EPOCH, recipient 10 EPOCH). Test datadir: `~/workspace/epoch/.testnet-docs/` (kept for reproduction; testnet only, no value).

### What is NOT yet verified — TBD

> **VERIFIED 2026-12-08 — two-node sync and reorg demo (M2, live).** Two real node processes (A RPC 19340/P2P 19341, B RPC 19342/P2P 19343, fresh datadirs `~/workspace/epoch/.testnet-m2/`). A mined alone to height 13 (tip `9cea94e07d74d2273a4d4b676324ca57d4f5ec244650e5cfff6de30370c07736`); B started with `--peers 127.0.0.1:19341` synced to the identical tip hash within ~1 s. Fork from common ancestor height 6 (`eb6cf24b…`): B mined 10 disconnected fork blocks (heights 7–16, tip `1faa8f1be6dbdb633cd5a74f8401194900a25e262a905c57989754294c59a3b0`) while A stayed at height 13. On reconnect, A adopted B's longer chain within 1 s (height 16, tip exactly `1faa8f1b…`); A's `blocks.jsonl` rewritten to 17 blocks, byte-identical to B's. UTXO rebuild exact: wallet A 300 EPOCH (heights 1–6 × 50), wallet B 500 EPOCH (heights 7–16 × 50); the 7 orphaned A-fork coinbases (350 EPOCH) are gone. Orphaned A h7/tip now return `block not found`. One real bug was found and fixed during this demo (see `implementation.md` §9: P2P `_try_assemble` never extended forward through stored orphans, so deep forks could not reorg — fixed, 12 lines, re-run to a full pass).

> **Live spend test — verified on two independent single-node chains (2026-12-08).** (1) Docs chain: 10 EPOCH sent, tx `224bfc1005f26dc5ccc27ac79083cf4ecdbb6b656650ed24cc18ff81dadcc842`, mined into block 84, recipient balance confirmed 10 EPOCH. (2) Spend-test chain (`~/workspace/epoch/.testnet-spend/`, 429 blocks): 10 EPOCH from `ep1nqkwksdwctvoqap4lcehp6t5ipjnjbbq` to `ep1z7kn3qbdz2ifwgzjwd5wq6sniysndiww`, tx `dfd3fc3b0a1783907a10779e17086a5b8fc331e98cccdd716b420b655eed53c5`, mined into block 49 (hash `8959091e…`), fee 0; balances reconcile exactly (sender 2,400 → 9,405.625 EPOCH after further mining, recipient 0 → 10 EPOCH); spent input absent from UTXO set; a double-spend resubmission was rejected (`input … not in UTXO set`).
>
> **VERIFIED 2026-12-08 — cross-node spend (two synced nodes).** Fresh datadir `~/workspace/epoch/.testnet-xnode/`, node A (RPC 19370 / P2P 19371) + node B (RPC 19372 / P2P 19373, peered to A). Miner on A mined 59 blocks to wallet 1 `ep1vmupxyg4yi3x5ffmoufo7azrmmvvj4kp` (2,950 EPOCH); B synced to the identical height/tip. Wallet 1 sent **10 EPOCH** to wallet 2 `ep1i3m4qomvkib35oacxs3z3j2c2zsiznho` via A's RPC, tx `072adfbed16a9977c00b4257695706ce644c1ef6be8c9fc47b5122c38ba1a271`, mined into **block 60** (1 input, 10 → recipient + 40 change, fee 0); after further mining both nodes agreed exactly (wallet 1: 9,939.98826372 EPOCH, wallet 2: 10 EPOCH, `listunspent` on both nodes shows the tx). **Spendable on B confirmed:** wallet 2 sent **4 EPOCH** back to wallet 1 via **B's** RPC, tx `79bece6b2490f1abc79c6f9c8b4a9c8c3dc237f5b6264768582f1f809794e4ef`, mined into **block 1977** on B (1 input, 4 → wallet 1 + 6 change); A synced to the identical tip `e80d7636…`, both nodes' `blocks.jsonl` byte-identical (2,529 blocks), final balances identical on both nodes (wallet 1: 9,943.99973821 EPOCH, wallet 2: 6 EPOCH — exact reconciliation: 10 − 4 = 6, plus mining rewards). Test datadir kept for reproduction; testnet only, no value.
>
> **FIXED 2026-12-08 — wallet UTXO selection.** `build_tx` now selects UTXOs **largest-first and skips zero-value UTXOs** (was smallest-first). Live proof: on a chain mined to height 4,299 (reward-0 era, 4,298 UTXOs incl. 999 zero-value), a 10 EPOCH send produced a **1-input** tx (`8ea95a27917434d954e5032735251b3b2f09a873736174b88f7c4ae36efbd006`, block 4299, 10 → recipient + 40 change, fee 0). See `implementation.md` §9(e).
>
> **FIXED 2026-12-08 — node/miner venv bootstrap.** `node/epoch-node` and `miner/epoch-miner` now re-exec themselves under the project venv when run with a Python that cannot import `pqcrypto` (same shim as the wallet). Verified live with system python3: node starts and serves RPC, a 429-block chain containing a spend replays past the spend block with zero "signature verification failed", and the miner mines valid blocks. See `implementation.md` §9(f). The §2 warning below is now historical; the commands still work exactly as written.
>
> **FIXED 2026-12-08 — stale test + deep-fork P2P reorg test.** `test_model_miner.test_coinbase_and_merkle` now expects the ratified coinbase `message="height=1"`. `test_chain.py` gained a §10 deep-fork P2P reorg test (fork diverging at height 1, below the tip, reorged over the wire). Full suite: `test_chain.py` 92/92, `tests/` 24/24, module self-tests all pass.

> **TBD — mainnet initial difficulty.** The testnet starts at 12 leading-zero bits. The mainnet initial difficulty (currently expected 20 bits) is still a launch-time decision. It will be fixed and announced before any mainnet genesis; it is not decided by this testnet.

No results are claimed for any of the above until they are actually run.

---

## 2. Prerequisites

- **Python 3.12.** Verified with Python 3.12.3. (No Go or Rust toolchain is needed for this reference implementation.)
- **The project virtual environment.** The chain's only non-stdlib dependency is `pqcrypto` (ML-DSA signatures), installed in the project's venv at `.venv/`. The node, miner, and wallet re-exec themselves under the venv automatically when run with a Python that lacks `pqcrypto`, so the commands below work with either `.venv/bin/python` or the system `python3`; using the venv Python directly is still the simplest path.
- **A clone of the repository.** No public repository exists yet, so there is no URL to give. When the code is published, clone it and work from the repository root:

```bash
git clone <repo-url>
cd epoch
```

> **Venv bootstrap — fixed 2026-12-08.** `node/epoch-node` and `miner/epoch-miner` now re-exec themselves under the project venv when run with a Python that cannot import `pqcrypto` (the same shim the CLI wallet already had). Running them with the system `python3` now works: the node starts, serves RPC, and validates spends. The failure mode described below (silent fail-closed signature verification under system Python) is now historical — it was verified fixed live by replaying a 429-block chain containing a spend under system python3 with zero verification failures. Using `.venv/bin/python` directly still works exactly as before.

---

## 3. Ports and defaults

| Service | Default port | Flag |
|---|---|---|
| P2P (node-to-node) | 19333 | `--port` |
| JSON-RPC (local, 127.0.0.1 only) | 19332 | `--rpc-port` |
| Chain data | `~/.epoch-testnet` | `--datadir` |
| Wallet keystore | `~/.epoch` | `--datadir` (wallet commands) |

The walkthrough below uses RPC **19360** and P2P **19361** so it does not clash with a node already running on the defaults. If you are the only node on your machine, you can omit `--port` / `--rpc-port` and use the defaults.

---

## 4. Walkthrough

Run each step in its own terminal (or background the node and miner). All commands are run from the repository root. Every "Expected output" block below is real output captured from the verification run described in §1 — addresses and hashes will differ on your run, the shapes will not.

### (a) Run a node

```bash
.venv/bin/python node/epoch-node --datadir .testnet-docs/datadir --port 19361 --rpc-port 19360
```

Expected output (one line; the timestamp will differ):

```
2026-12-08 01:09:33,013 INFO EPOCH testnet node started: height=0 tip=b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8 p2p=:19361 rpc=127.0.0.1:19360 datadir=.testnet-docs/datadir
```

`height=0` means the node is at genesis. The tip hash must be `b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8` — if it is anything else, you are not on the testnet genesis. Leave the node running.

Check it answers RPC (in another terminal):

```bash
curl -s -X POST http://127.0.0.1:19360 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}'
```

Expected output:

```json
{"jsonrpc": "2.0", "result": 1, "id": 1}
```

Note: `getblockcount` returns the **number of blocks**, which is `height + 1` — it is 1 at genesis (height 0), not 0.

### (b) Create a wallet

```bash
./wallet/epoch-wallet new --datadir .testnet-docs/wallet1
./wallet/epoch-wallet new --datadir .testnet-docs/wallet2
./wallet/epoch-wallet address --datadir .testnet-docs/wallet1
```

Expected output:

```
Created new testnet wallet in .testnet-docs/wallet1
Address: ep1t2erlhaimirpijrmvo7p3upf7kagpmks
Keep the keystore file private — it holds the secret key in plaintext.
Created new testnet wallet in .testnet-docs/wallet2
Address: ep1bvq3yjo5qmh6vxld6wy5x3qunxtpdsan
Keep the keystore file private — it holds the secret key in plaintext.
ep1t2erlhaimirpijrmvo7p3upf7kagpmks
```

Addresses are `ep1` + 32 lowercase base32 characters, derived from the ML-DSA public key (`ep1` + base32 of `sha256(pubkey)[:20]`). The keystore is `<datadir>/wallet.json`, mode 0600, and holds the secret key **in plaintext** — testnet only. Never share it, never commit it, never paste its contents anywhere. (The addresses above are throwaway testnet wallets from this document's verification run; they hold testnet coins with no value.)

Running `new` twice in the same datadir fails rather than overwriting: `error: wallet already exists: <path>` — an existing key is never silently destroyed.

### (c) Mine

Point the external miner at your node, paying coinbase to the first wallet's address:

```bash
.venv/bin/python miner/epoch-miner --rpc-url http://127.0.0.1:19360 \
  --address ep1t2erlhaimirpijrmvo7p3upf7kagpmks --threads 2
```

Expected output (repeating lines; nonces and times will differ):

```
[miner] mined height 51 nonce 1600 in 0.07s; submitting...
[miner] submitblock height 51: {'accepted': True, 'error': None}
[miner] mined height 52 nonce 4007 in 0.19s; submitting...
[miner] submitblock height 52: {'accepted': True, 'error': None}
[miner] mined height 53 nonce 861 in 0.04s; submitting...
[miner] submitblock height 53: {'accepted': True, 'error': None}
```

Two things to know:

- **Blocks come fast on this testnet.** The testnet targets 10-second blocks with difficulty adjustment every 20 blocks and starts at 12 bits, but a CPU mines sub-second blocks, so difficulty collapses toward 1 bit (spec-correct — see §6). In the verification run, 53 blocks were mined in about 12 seconds, and a further 5 seconds of mining reached block 1,010. Do not be surprised by the speed; it is the testnet's accelerated parameters, not a bug.
- **`--threads` adds little speed.** The miner is pure Python and threads share the GIL; `--threads 2` was used in the verification run and behaved the same as `--threads 1`. The GPU path is future work — the model is GPU-friendly by construction, but this reference miner is CPU-only.

If the node is not reachable, the miner does not exit — it retries forever, printing once every 5 seconds:

```
[miner] getblocktemplate failed: RPC getblocktemplate to http://127.0.0.1:19360 failed: <urlopen error [Errno 111] Connection refused>; retry in 5s
```

The node itself logs nothing per block for externally mined blocks (only startup/shutdown lines); the miner's log is where each mined block appears. (The node's built-in `--mine-to <address>` in-process miner is an alternative; it logs `mined block height=N nonce=M` itself. The external miner is the recommended path.)

### (d) Check balance

```bash
./wallet/epoch-wallet balance ep1t2erlhaimirpijrmvo7p3upf7kagpmks --rpc-url http://127.0.0.1:19360
```

Expected output (after ~12 seconds of mining, 53 blocks × 50 EPOCH):

```
265000000000 uEPOCH (2650 EPOCH)
```

Balances are shown in both units: integer uEPOCH (1 EPOCH = 10^8 uEPOCH) and EPOCH. The 50 EPOCH in the genesis block is **unspendable by design** (it pays a fixed placeholder address), so a miner's balance is exactly `mined_blocks × current_reward` — no genesis coins are included.

After more mining the halving becomes visible. At block 1,010 the same command returned:

```
993042968748 uEPOCH (9930.42968748 EPOCH)
```

That is the sum of the 100-block halving eras (100 × 50, then 100 × 25, 100 × 12.5, …) minus the 10 EPOCH sent in step (e) — the halving schedule working as specified.

### (e) Send EPOCH to another wallet

Stop the miner first (Ctrl-C), so the chain is still while you send — otherwise the numbers move under you. Then send 10 EPOCH from wallet1 to wallet2:

```bash
./wallet/epoch-wallet send --to ep1bvq3yjo5qmh6vxld6wy5x3qunxtpdsan --amount 10 \
  --datadir .testnet-docs/wallet1 --rpc-url http://127.0.0.1:19360
```

Expected output:

```
Transaction 224bfc1005f26dc5ccc27ac79083cf4ecdbb6b656650ed24cc18ff81dadcc842:
  1000000000 uEPOCH (10 EPOCH) -> ep1bvq3yjo5qmh6vxld6wy5x3qunxtpdsan
Submitted. Node returned: 224bfc1005f26dc5ccc27ac79083cf4ecdbb6b656650ed24cc18ff81dadcc842
```

Notes:

- **The fee is 0.** The wallet selects UTXOs largest-first (skipping zero-value UTXOs) and returns any surplus to the sender as a change output. Here it spent a 50 EPOCH coinbase output: 10 EPOCH to the recipient, 40 EPOCH change back to the sender.
- **"Submitted" does not mean "confirmed".** The transaction is in the node's mempool at this point. A balance check immediately after sending still shows the recipient at zero:

```
0 uEPOCH (0 EPOCH)
```

Restart the miner for a few seconds so the transaction is mined into a block, then check both balances:

```bash
./wallet/epoch-wallet balance ep1bvq3yjo5qmh6vxld6wy5x3qunxtpdsan --rpc-url http://127.0.0.1:19360
./wallet/epoch-wallet balance ep1t2erlhaimirpijrmvo7p3upf7kagpmks --rpc-url http://127.0.0.1:19360
```

Expected output (balances at block 1,010 in the verification run):

```
1000000000 uEPOCH (10 EPOCH)
993042968748 uEPOCH (9930.42968748 EPOCH)
```

Confirm the transaction is in a block with `getblock` (block 84 in the verification run) and `listunspent`:

```bash
curl -s -X POST http://127.0.0.1:19360 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getblock","params":[84]}'
curl -s -X POST http://127.0.0.1:19360 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"listunspent","params":["ep1bvq3yjo5qmh6vxld6wy5x3qunxtpdsan"]}'
```

Expected: `getblock` returns a block with 2 transactions — the coinbase (`"message": "height=84"`, 50 EPOCH to the miner) and the spend. `listunspent` returns:

```json
{"jsonrpc": "2.0", "result": [{"txid": "224bfc1005f26dc5ccc27ac79083cf4ecdbb6b656650ed24cc18ff81dadcc842", "vout": 0, "amount": 1000000000, "address": "ep1bvq3yjo5qmh6vxld6wy5x3qunxtpdsan"}], "id": 1}
```

When you are done, stop the miner (Ctrl-C) and the node (Ctrl-C or SIGTERM; the node logs `stopping node (height=N)`). Check the ports are free before your next run.

---

## 5. Genesis announcement plan

The launch follows the Bitcoin model: the rules are published, the code is public, and anyone can mine from block 0. The order matters — **code must be public before the announced genesis time**. Publish in this order:

1. **Repository public.** Node, miner, wallet, and this document, with no author name and no link to any real-world identity. The genesis block is fixed in the code (`GENESIS_TIME`, genesis message, genesis hash) so anyone can verify they are running the same chain.
2. **Whitepaper published.** `whitepaper/EPOCH-whitepaper.md` as the design statement, alongside the frozen `docs/design.md`.
3. **Node and miner code public and runnable.** The exact commands in §4 must work from a fresh clone. Anyone who follows them before genesis should be able to start a node and mine the testnet chain immediately — that is the rehearsal for mainnet.
4. **Genesis time announced.** A single public announcement, from the project's pseudonymous accounts only, stating the genesis time and the genesis message. The suggested genesis message is:
   > "The AI era has arrived."
5. **Launch.** At the announced time, the genesis block is mined and the network starts. The founder mines like everyone else — no head start is possible once the code and the time are public, because anyone can be ready at block 0.

Rules for the announcement itself:

- Announce the time **in advance**, with enough lead for people to clone the code and be ready. Never announce a genesis time before the code is public.
- The announcement carries no author name, no contact, and no real-world identity.
- Nothing in the announcement promises value, a price, a listing, or any return. The chain starts with no pool, no listing, and no price — exactly like Bitcoin on its first day.

---

## 6. Known limitations

- **Python reference performance.** This is a reference implementation proving the rules, not production performance. Blocks are validated by replaying `blocks.jsonl` on startup, mining is CPU-only pure Python, and the model puzzle runs in a single process. A Rust/Go rewrite is planned before any mainnet.
- **Difficulty collapses under sub-second mining.** On the testnet, blocks are mined in well under a second, so the difficulty adjustment (which can move at most 1 bit per 20-block window, with actual window time clamped to ≥ 1 second) drives `target_bits` toward 1. This is spec-correct per the formula in `implementation.md` §4 — the testnet's 10-second target and 20-block window are accelerated parameters, and fast CPU mining saturates them. On mainnet, with a 600-second target and real mining power, the same formula behaves as designed. Do not "fix" the collapse by changing the formula on the testnet; it is the formula working as written.
- **No security audit.** The code has had no external audit. The cryptography itself is not hand-rolled (ML-DSA via `pqcrypto`, hashing via stdlib `hashlib`), but the chain, wallet, networking, and RPC code are new and unaudited. Treat the testnet as an experiment, and report bugs rather than assuming correctness.
- **Testnet coins have no value.** Testnet EPOCH cannot be sold, is not listed anywhere, and will never convert into anything. Anyone offering to buy or sell testnet coins is running a scam.
- **Plaintext keystore.** The CLI wallet stores the secret key unencrypted in `<datadir>/wallet.json` (mode 0600). This is a deliberate simplification for the testnet reference wallet, not an oversight — but it means the file must never leave your machine.
- **Mainnet initial difficulty is still TBD.** The testnet starts at 12 leading-zero bits. The mainnet initial difficulty (currently expected 20 bits) is a launch-time decision and will be fixed and announced before any mainnet genesis.
- **No privacy yet.** Shielded transactions (STARK-based, Phase 2) are not in this version and are not promised on any date. All testnet transactions are transparent.
- **Two-node sync, reorg, and cross-node spends are verified** — see §1 (M2 demo, deep-fork P2P reorg test, cross-node spend demo).
- **Cold-start security.** Like every new proof-of-work chain, the testnet starts with little mining power, so a 51% attack is cheap in the early days. This is expected and stated openly in the whitepaper; the mitigations are a public launch, a public miner, and growing mining power over time.
- **Use the venv Python — or don't.** The node, miner, and wallet all re-exec themselves under the project venv when run with a Python that cannot import `pqcrypto` (fixed 2026-12-08). Using `.venv/bin/python` directly still works exactly as before; running with system `python3` now works too.

---

## 7. Anonymity reminder

- **No personal information in any issue, PR, message, or commit.** No name, team, contact, email, or real-world identity is attached to the project anywhere — not in this repo, the whitepaper, or any project account.
- **Project accounts are fresh and pseudonymous.** GitHub, X, email, and domain (if any) are created new for this project only, with no link to any personal account.
- **Early mining uses fresh, unlinked wallets and keys only** — never a known wallet, and never any address associated with a personal identity.
- **Never mention the project from personal channels** (personal X, chat, email, or any other account). All communication goes through the project's pseudonymous accounts only.
- **No fake personal identity is invented either.** Anonymity here means omission, not a persona.
- **No hardcoded secrets** in code, docs, comments, or test data. Test wallets created while writing documentation are throwaway testnet wallets; their keystores stay in the local test datadir and are never published.
