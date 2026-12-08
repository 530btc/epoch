# miner/

Placeholder. The EPOCH miner implementation will live here.

## Planned contents

- **AI-model proof-of-work:** run the current epoch's small deterministic quantized neural-network inference (fixed-point, same result on any machine) on block-header-derived inputs, hash the inference output, and iterate until the hash is below the current target.
- **Epoch model rotation:** derive the current epoch's model deterministically from chain state (e.g. seeded by the previous epoch's block hash), following the rotation every 2,016 blocks. No model is ever fetched from a server.
- **GPU execution:** the puzzle is built for general AI hardware (GPUs) — the same hardware that runs AI models. CPU fallback for testing and low-power mining.
- **Pool/standalone modes:** solo mining against a local node, plus (optionally) a stratum-style pool protocol so small miners can combine.
- **Agent interface:** the miner is intended to be run by AI agents; it will expose a simple status/control interface for agent operators.

## Status

Not started. See [../docs/design.md](../docs/design.md) for the frozen design decisions and [../whitepaper/EPOCH-whitepaper.md](../whitepaper/EPOCH-whitepaper.md) for the full whitepaper.
