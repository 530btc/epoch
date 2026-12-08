# node/

Placeholder. The EPOCH node implementation will live here.

## Planned contents

- **Consensus:** block validation, difficulty adjustment (every 2,016 blocks, 10-minute target), halving schedule (210,000 blocks), fork-choice (longest valid chain).
- **Cryptography:** ML-DSA (NIST FIPS 204) signatures for all transactions; no ECDSA anywhere in the protocol.
- **Mining puzzle verification:** re-running the small deterministic quantized neural-network inference to verify a block's proof, and deriving the current epoch's model deterministically from chain state.
- **Networking:** peer-to-peer block and transaction propagation, plus seed peers for first connection.
- **Storage:** the ledger (UTXO set or account state — to be decided during implementation).
- **RPC / wallet interface:** a minimal interface for submitting transactions, querying balances, and running a wallet.

## Status

Not started. See [../docs/design.md](../docs/design.md) for the frozen design decisions and [../whitepaper/EPOCH-whitepaper.md](../whitepaper/EPOCH-whitepaper.md) for the full whitepaper.
