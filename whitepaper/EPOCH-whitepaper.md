# EPOCH: A Quantum-Resistant Proof-of-AI-Compute Chain

**Draft v0.1 — 2026-12-08**

> Status: draft for discussion. The design decisions in this paper are frozen unless explicitly marked TBD. No code has been written yet. Nothing in this paper is a promise of value, a price prediction, or an offer of any kind.
>
> This paper has no named author. EPOCH is launched pseudonymously: there is no team, no contact, and no real-world identity attached to it. The code and the chain speak for themselves.

---

## Abstract

EPOCH is a standalone Layer 1 blockchain with a Bitcoin-style fair launch. There is no premine, no presale, no team allocation, no admin key, no owner, and no governance. All rules are fixed at genesis. Once launched, anyone can mine forever and nobody — including the founder — can change the rules.

The coin is mined by AI compute. Miners run a small, deterministic, quantized neural-network inference and hash its output; a hash below the target is a valid block. The model rotates every epoch and is derived from chain state, so no fixed ASIC can target it — only general AI hardware (GPUs) can mine. Signatures use NIST post-quantum ML-DSA instead of ECDSA, so the chain is quantum-resistant from day one. Privacy, in the form of optional shielded transactions, is a Phase 2 goal using STARKs.

The total supply is 21,000,000 EPOCH. The initial block reward is 50 EPOCH, halving every 210,000 blocks, exactly mirroring Bitcoin's issuance. Difficulty adjusts every 2,016 blocks to target 10 minutes per block.

---

## 1. Introduction

The AI era has arrived. Compute is the defining resource of this era — the equivalent of what energy and land were to earlier ones. But compute is concentrated: a small number of companies own most of it, and most so-called "AI coins" repeat the oldest pattern in crypto — a team premines or presells the supply, then sells the story to everyone else.

Bitcoin proved a different way to launch a currency: publish the rules, start at zero, and let anyone mine from the first block. No allocation to insiders, no sale, no administrator. Satoshi mined like everyone else and then disappeared; the chain has run on its own economics ever since.

EPOCH applies that launch model to the AI era. It is a standalone chain, not a token on someone else's chain. Its miners are AI agents running on AI hardware. Its cryptography is chosen for the decades ahead, not the decade behind it.

---

## 2. Design Principles

1. **Fair launch.** Zero coins exist before block 0. There is no premine, no presale, no team allocation, and no investor allocation. The founder is the first miner — nothing more.
2. **No administrator.** There is no owner key, no multisig, no governance contract, and no upgrade mechanism. Once deployed, the rules cannot be changed by any single party, including the founder. A rule change would require a hard fork adopted by the network as a whole.
3. **Fixed rules.** Total supply, block reward, halving schedule, difficulty adjustment, mining puzzle, and signature scheme are all fixed at genesis.
4. **Set-and-forget.** The chain is designed to run on its own economics. It needs miners and node operators, acting in their own interest — it does not need a founder, a foundation, or a maintenance team.
5. **Verifiable, not trusted.** Every claim in this paper must be checkable in the public code and on the chain itself. If it cannot be verified, it should not be believed.

---

## 3. Issuance

| Parameter | Value |
|---|---|
| Maximum supply | 21,000,000 EPOCH |
| Initial block reward | 50 EPOCH per block |
| Halving interval | Every 210,000 blocks (50 → 25 → 12.5 → …) |
| Difficulty adjustment | Every 2,016 blocks |
| Target block time | 10 minutes |
| Miner income | Block reward + transaction fees |

The issuance schedule mirrors Bitcoin exactly: 210,000 blocks × 50 EPOCH = 10,500,000 in the first era, then 5,250,000, then 2,625,000, and so on. The sum converges to exactly 21,000,000. The last fraction of a coin is mined many decades after launch; after the subsidy ends, miners are paid by transaction fees alone.

Difficulty adjusts every 2,016 blocks based on how fast the previous 2,016 blocks were found. If blocks came too fast, difficulty rises; too slow, it falls. The target is always an average of 10 minutes per block, regardless of how much mining power joins or leaves. This is the self-regulating loop that keeps the chain running "normally" on its own: when price falls and some miners switch off, difficulty falls with them, and the remaining miners keep earning.

---

## 4. Mining: Proof of AI Compute

Mining is the mechanism by which new coins enter circulation and by which the chain agrees on its history. In EPOCH, the mining puzzle is AI compute.

**How a block is mined.** A miner takes the block header, runs a small neural-network inference on an input derived from it, and hashes the inference output. If the resulting hash is below the current target, the block is valid. The miner broadcasts it; every other node verifies it independently before accepting it.

**The model is small and deterministic.** The network uses a small quantized neural network with fixed-point arithmetic, so the same input always produces the same output on any machine. Any node can re-run the model in milliseconds to verify a block. Verification is cheap and trustless — no node has to take a miner's word for anything.

**The model rotates every epoch.** Every 2,016 blocks (one epoch), the model changes. The next model is derived deterministically from chain state — for example, seeded by the previous epoch's block hash — so it is unpredictable in advance and requires no input from any server, administrator, or external party. Because the model keeps changing, a fixed-function chip (ASIC) built for one model cannot dominate mining. Only general-purpose AI hardware — GPUs, the same hardware that runs AI models everywhere — can follow the rotation. This is what makes AI compute, rather than single-purpose hashing hardware, the mining method of this chain.

**The miners are AI agents.** The intended miners are AI agents running the open-source miner on GPU hardware. The chain itself is permissionless — anyone with the hardware can mine — but the puzzle is built for the AI compute fleet.

**An honest limitation.** The mining puzzle is real neural-network computation: a genuine forward pass through a real model. But it is not yet inference work performed for paying customers. No one is buying the outputs of these inferences today. Turning mining into useful inference jobs for real demand is a Phase 2 goal — an AI task market in which miners take on real inference tasks and are paid extra for them, with results verified by spot-check replication. Phase 1 ships the chain and the mining puzzle; Phase 2 is a later addition and is not guaranteed.

---

## 5. Quantum Resistance

Bitcoin's signatures use ECDSA (secp256k1). A sufficiently powerful quantum computer running Shor's algorithm could, in theory, derive a private key from a revealed public key — which happens whenever an address spends. No machine today can do this. Expert estimates generally put a cryptographically relevant quantum computer 10 to 30 or more years away, if it ever arrives. Bitcoin is not broken today, and may never be broken this way. But a chain designed now does not need to inherit the risk.

EPOCH therefore uses **ML-DSA** (NIST FIPS 204, formerly CRYSTALS-Dilithium) for all signatures, from day one. ML-DSA is a lattice-based signature scheme standardized by NIST specifically as a post-quantum standard. It is believed to resist both classical and quantum attacks. The issue that ECDSA chains may one day face simply never arises here.

Two trade-offs are stated openly:

- **Size and speed.** Post-quantum signatures are larger and slower than ECDSA (an ML-DSA signature is on the order of a few kilobytes, versus ~70 bytes for ECDSA). Blocks carry fewer transactions per byte, and verification costs more. This is the price of quantum resistance, and it is accepted deliberately.
- **Mining is a separate question.** The mining puzzle uses a hash function. Grover's algorithm gives a quantum computer at most a quadratic speedup on hash search — it does not break hashing, and the difficulty adjustment absorbs the difference exactly as it absorbs any change in mining power.

---

## 6. Privacy (Phase 2)

EPOCH's privacy goal is Zcash-like: optional shielded transactions in which sender, receiver, and amount are hidden, while the transaction remains verifiable on-chain. Privacy is optional, not mandatory; transparent transactions work exactly like Bitcoin's.

One deliberate difference from Zcash: Zcash's shielded transactions use zk-SNARKs, which rely on elliptic-curve cryptography — the same family of mathematics that Shor's algorithm threatens in principle. A chain that is quantum-resistant in its signatures but quantum-vulnerable in its privacy would be inconsistent.

EPOCH therefore plans to use **STARKs** for shielded transactions. STARKs are built on hash functions, not elliptic curves, and are considered quantum-resistant. This keeps the privacy layer consistent with the rest of the chain's cryptography.

Privacy is **not in the launch version**. It is a Phase 2 goal, to be added only if and when the network adopts it through a hard fork. It is not promised on any date, and the chain is complete and usable without it.

---

## 7. Launch and Immutability

**Public announcement.** The launch date and time are announced publicly in advance. The full node code and the miner are published before launch, so that anyone — not only the founder — can mine from block 0. Publication is pseudonymous: the code, the miner, and the announcement carry no author name and no link to any real-world identity.

**Genesis block.** The genesis block carries a message in the style of Satoshi's note in Bitcoin's first block. Suggested message: *"The AI era has arrived."*

**No one can change the rules.** There is no admin key and no upgrade path. The founder's only privilege is being the first miner. After launch, changing any rule — supply, reward, difficulty, puzzle, signatures — would require a hard fork that the network's miners, node operators, and users adopt voluntarily. No individual, company, or foundation can impose one.

**Set-and-forget.** The chain's economics are self-regulating: difficulty follows mining power, rewards follow the halving schedule, and fees follow usage. The chain does not need its founder to operate it. Node operators may still need to fix software bugs if any are found — as Bitcoin Core is maintained to this day — but a software fix cannot change the consensus rules; only the network adopting a new version can do that, and only by broad agreement.

---

## 8. Founder Reward

There is **no protocol founder allocation**. No coins are reserved for the founder, the team, or any investor at genesis or at any later point.

The founder's reward is the same one Satoshi took: **being the first miner**. At launch, difficulty is at its minimum and competition is zero, so the founder's miners accumulate coins quickly — just as Satoshi mined roughly the first million bitcoins while the network was small. Anyone who shows up at block 0 has the same opportunity; the advantage is one of timing and preparation, not of protocol privilege.

**Development fund: none.** Decided before launch: no share of block rewards funds development. The pure Bitcoin model is adopted — the founder's only reward is early mining. No development fund will be added afterwards.

---

## 9. Risks and Honest Limitations

- **No price at launch, and no promise of one.** EPOCH starts with no pool, no listing, and no price — exactly like Bitcoin on its first day. Whether it ever has value depends entirely on whether anyone wants it. Nothing in this paper is a prediction or a promise of value.
- **Cold-start security.** A new proof-of-work chain starts with little mining power, so a 51% attack is cheap in the early days. This is true of every new PoW chain, including Bitcoin in 2009. The mitigations are a public launch, a public miner, and growing mining power over time. No claim of security beyond what the mining power justifies will be made.
- **The mining puzzle is not yet useful work.** The puzzle is real neural-network compute, but it does not serve paying inference customers today. The AI task market is a Phase 2 goal, not a launch feature.
- **Post-quantum signatures cost more.** ML-DSA signatures are larger and slower than ECDSA. Throughput per byte is lower. This is a deliberate trade-off.
- **Software still needs care.** "Set-and-forget" means the founder does not operate the chain. It does not mean the software is perfect. If a critical bug is found, node operators must choose to upgrade — and the rules themselves can only change if the network as a whole adopts a fork.
- **Privacy is not guaranteed.** STARK-based shielded transactions are a Phase 2 goal. They may be delayed or never ship. The chain does not depend on them.
- **Regulation and law.** Nothing here is legal advice. Anyone participating is responsible for complying with the laws of their own jurisdiction.

---

*EPOCH is an experiment in launching a currency the way Bitcoin was launched — in the open, from zero, with fixed rules — for the era in which AI compute is the resource that matters. Whether it matters is for the network to decide, one block at a time.*
