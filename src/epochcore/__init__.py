"""EPOCH core package (testnet reference implementation).

Modules (see docs/implementation.md for the frozen contract):
  params  - TESTNET / MAINNET parameter sets, money constants
  types   - canonical JSON, hashing, merkle root, Tx/Block helpers
  chain   - ChainState: UTXO set, validation, reward, difficulty, reorg
  net     - P2P over TCP, newline-delimited JSON
  rpc     - local HTTP JSON-RPC bound to 127.0.0.1 only
  crypto  - (parallel worker) ML-DSA wrapper, address derivation
  model   - (parallel worker) AI-model PoW puzzle
  wallet  - (parallel worker) keystore / CLI wallet
  miner   - (parallel worker) mining loop

Testnet only. No mainnet deployment, no real money, no personal info.
"""

__version__ = "0.1.0-testnet"
