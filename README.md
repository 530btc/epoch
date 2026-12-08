# EPOCH

**Epoch Chain — a quantum-resistant proof-of-AI-compute blockchain with a Bitcoin-style fair launch.**

EPOCH is a standalone Layer 1 blockchain. It is not a token on another chain.

The idea is simple: the AI era has arrived, and AI compute is its defining resource. EPOCH is mined by AI compute — miners run a small, deterministic, quantized neural-network inference and hash its output. The model rotates every epoch and is derived from chain state, so no fixed ASIC can target it; only general AI hardware (GPUs) can mine. The launch copies Bitcoin: no premine, no presale, no team allocation, no admin keys, no owner, no governance. All rules are fixed at genesis. Once launched, anyone can mine forever and nobody — including the founder — can change the rules.

Signatures use NIST post-quantum ML-DSA instead of ECDSA, so the chain is quantum-resistant from day one. Optional shielded transactions (Zcash-like privacy, built on STARKs instead of zk-SNARKs) are a Phase 2 goal.

Total supply is 21,000,000 EPOCH. Initial block reward is 50 EPOCH, halving every 210,000 blocks. Difficulty adjusts every 2,016 blocks to target 10 minutes per block.

## Read the whitepaper

[whitepaper/EPOCH-whitepaper.md](whitepaper/EPOCH-whitepaper.md) — the full design: fair launch, issuance, AI-model mining, quantum resistance, privacy (Phase 2), launch and immutability, founder reward, and an honest list of risks and limitations.

## Repository layout

```
epoch/
├── whitepaper/     The whitepaper (EPOCH-whitepaper.md)
├── docs/           Frozen design decisions (design.md), implementation notes
│                   (implementation.md), public-testnet guide (public-testnet.md)
├── node/           Node CLI, Python reference (epoch-node)
├── miner/          Miner CLI, Python reference (epoch-miner)
├── wallet/         Wallet CLI, Python reference (epoch-wallet)
├── src/            Python reference implementation (epochcore: chain, model puzzle,
│                   ML-DSA crypto, P2P, RPC, wallet)
├── tests/          Python test suites
└── rust/           Rust implementation (production path): same rules, same
                    test vectors, verified against the Python chains
```

## Status

- Whitepaper: draft v0.1 (2026-12-08).
- Node, miner, wallet: Python reference implementation, working. Local testnet
  verified: single-node mining, two-node sync and reorg, live spends on one
  node and across two synced nodes, test suite 92/92 passing.
- Rust implementation (`rust/`): same rules, ported to Rust for production.
  Verified against the Python chains (both testnets replay block-for-block)
  and its own suite (51/51 lib, 92/92 chain checks, 10/10 crypto/wallet,
  14/14 model/miner). See `rust/README.md`.
- This is a **reference implementation proving the rules**, not production
  performance. A Rust/Go rewrite and a security audit are planned before any
  mainnet. Do not treat this code as production-safe.
- Public testnet: launch in progress; genesis time will be announced here and
  on X before launch.
- Launch date: not announced.

## Follow the project

- X account: TBD.
- GitHub: this repository.

## Principles

1. Fair launch — zero coins before block 0.
2. No administrator — no keys, no governance, no upgrade path.
3. Fixed rules — everything is decided at genesis.
4. Verifiable, not trusted — if it cannot be checked in the public code and on the chain, do not believe it.
5. Pseudonymous — no named author, team, or contact. The project speaks through its code, not through any person.
