# EPOCH — Frozen Design Decisions

This document records the design decisions agreed for Epoch Chain. They are frozen unless explicitly marked TBD. Any change to a frozen item requires a new decision by the founder before launch — after launch, no one can change them at all.

## Identity

- **Name:** EPOCH (Epoch Chain)
- **Coin:** EPOCH
- **Type:** Standalone Layer 1 blockchain. NOT a token on BSC, Ethereum, Solana, or any other chain.
- **Core identity:** AI compute. The coin is mined BY AI compute (neural-network inference puzzle), mined BY AI agents running on AI hardware (GPUs), and — from Phase 2 — spent ON AI compute (customers pay EPOCH for inference jobs in the task market). Quantum resistance and privacy are protection for that core, not the core itself.
- **Names rejected after collision checks (2026-12-08):** ERA (Caldera, listed on Binance), NOVA ($13.5M Bittensor subnet token), WAVE (multiple live tokens), DAWN (Dawn Protocol), QUBIT (Qubit quantum-DePIN project + Solana memecoin), AEGIS (multiple tokens, one newly launched with real volume).

## Launch model (Bitcoin-style fair launch)

- No premine. No presale. No team allocation. No investor allocation. Zero coins before block 0.
- No admin keys, no owner, no multisig, no governance, no upgrade mechanism.
- All rules fixed at genesis.
- Set-and-forget: once launched, the chain runs on its own economics. Anyone can mine forever; nobody (including the founder) can change the rules unilaterally. A rule change would require a hard fork adopted by the network as a whole.
- Launch date/time announced publicly in advance. Full node code and miner published before launch so anyone can mine from block 0.
- Genesis block message (suggested): "The AI era has arrived."

## Issuance

- Maximum supply: **21,000,000 EPOCH**, fixed.
- Initial block reward: **50 EPOCH** per block.
- Halving: every **210,000 blocks** (50 → 25 → 12.5 → …). Total converges to exactly 21,000,000, mirroring Bitcoin.
- Difficulty adjustment: every **2,016 blocks**, targeting **10 minutes** per block.
- Miner income: block reward + transaction fees.

## Mining (proof of AI compute)

- Miners run a **small deterministic quantized neural-network inference** (fixed-point arithmetic, same result on any machine) and hash the inference output. Hash below target = valid block.
- Any node can re-run the small model to verify a block. Verification is cheap and trustless.
- The model **rotates every epoch (2,016 blocks)** and is **derived deterministically from chain state** (e.g. seeded by the previous epoch's block hash). No server, administrator, or external input is involved.
- Purpose of rotation: no fixed ASIC can target a changing model. Only general AI hardware (GPUs) can mine.
- Miners are AI agents. The chain itself is permissionless — anyone with the hardware can mine.
- **Honest scope (Phase 1):** the puzzle is real neural-network compute, but it is NOT yet inference work for paying customers. That is Phase 2.

## Wallet (Phase 1, launch)

- A new chain needs its own wallet. Existing wallets (MetaMask etc.) cannot be reused: they speak ECDSA/secp256k1, while EPOCH uses ML-DSA keys.
- Launch version: a command-line wallet built into the node software (like Bitcoin Core's built-in wallet). It generates ML-DSA keypairs, derives EPOCH addresses, signs transactions, and receives block rewards (coinbase pays to the miner's wallet address).
- Address format is defined by the protocol (derived from the ML-DSA public key).
- GUI / mobile / browser wallets are later work, ideally built by the community after launch.

## Quantum resistance

- Signatures: **NIST post-quantum ML-DSA (FIPS 204)**, NOT ECDSA.
- Rationale: Shor's algorithm could in theory break ECDSA by deriving private keys from revealed public keys. No machine today can do it (expert estimates: 10–30+ years, if ever). EPOCH avoids the issue from day one.
- Mining hash: Grover's algorithm gives at most a quadratic speedup on hash search; it does not break hashing, and difficulty adjustment absorbs it.
- Accepted trade-off: ML-DSA signatures are larger and slower than ECDSA (kilobytes vs ~70 bytes). Throughput per byte is lower.

## Privacy (Phase 2, NOT launch)

- Goal: Zcash-like **optional** shielded transactions (sender, receiver, amount hidden, still verifiable on-chain).
- Primitive: **STARKs** (hash-based, quantum-resistant), NOT Zcash's zk-SNARKs (elliptic-curve-based, quantum-vulnerable in principle).
- Not in the launch version. Added later only if the network adopts it via hard fork. Not promised on any date.

## Founder reward

- **No protocol founder allocation.** The founder is simply the first miner. Early mining at minimum difficulty is the reward (as with Satoshi's ~1M BTC).
- **Development fund: none. Decided 2026-12-08.** No share of block rewards funds development. The pure Bitcoin model is adopted: the founder's only reward is early mining. This is final and fixed in the genesis rules; no fund will be added later.

## Anonymity rules

- The founder remains fully anonymous, like Satoshi. No name, team, contact, or real-world identity is attached to the project anywhere — not in this repo, the whitepaper, or any project account.
- All project accounts are fresh and pseudonymous: GitHub, X, email, and domain (if any) are created new for this project only, with no link to the founder's personal accounts.
- Early mining uses fresh, unlinked wallets and keys only — never the founder's known wallets, and never any address associated with the founder.
- The project is never mentioned from the founder's personal channels (personal X, chat, email, or any other account). All communication goes through the project's pseudonymous accounts only.
- No fake personal identity is invented either. Anonymity here means omission, not a persona.

## Phase 2 goals (not launch, not guaranteed)

1. AI task market: miners take real inference jobs for paying customers, extra rewards, verified by spot-check replication.
2. STARK-based optional shielded transactions.

## What this project is NOT

- Not a BSC/ERC-20/SPL token.
- Not a presale, ICO, or fundraise of any kind.
- Not a promise of price or value. EPOCH starts with no pool, no listing, and no price.
- Not maintained by a foundation after launch. Node operators may fix software bugs, but they cannot change consensus rules without network-wide adoption.
