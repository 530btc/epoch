# EPOCH — Rust port (mainnet path)

Status: COMPLETE and verified 2026-12-08 (coordinator re-ran the full
suite independently — see "Verification evidence" below). The Python
reference implementation (`~/workspace/epoch/src/epochcore/`, published
at https://github.com/530btc/epoch) is the spec. This Rust workspace is
a port of it for production performance and safety. It stays LOCAL until
the user approves publication. Do NOT push to GitHub. Do NOT touch the
Python code. No mainnet deployment.

## Frozen rules (from `../docs/design.md` and `../docs/implementation.md`)

- Consensus constants are frozen: 21,000,000 EPOCH max, 50 EPOCH initial
  reward, halving every 210,000 blocks (testnet: 100), difficulty every
  2,016 blocks (testnet: 20) targeting 10 min (testnet: 10 s).
- ML-DSA-65 signatures (FIPS 204), NOT ECDSA. Never implement lattice
  crypto yourself. The `ml-dsa` crate (RustCrypto, FIPS 204 final) is the
  only crypto dependency. Verify it against the Python vectors before
  building on it.
- Ratified spec deviations (implement the FIXED behavior, not the
  original spec text):
  - Bias scale: int32 bias words are arithmetic-shifted right by 16
    (`b >> 16`) before use. The literal full-range int32 bias is
    degenerate (1 distinct output per 200 inputs) and unminable.
  - Coinbase txid: a coinbase carrying a `message` field includes that
    message in its txid preimage. Miners MUST set `message="height=<h>"`.
    Validation additionally rejects a block whose coinbase (txid, 0) is
    already unspent (BIP30-style).
  - RPC additions: `listunspent(address)` and `model_seed` in
    `getblocktemplate` (both required by the miner/wallet).
  - P2P reorg assembly: after the backward walk to a known parent,
    extend FORWARD through stored orphans before the longer+valid check.
- Determinism rule: the consensus path uses integer arithmetic only, no
  floats. Rust `>>` on signed ints is arithmetic (floor), matching
  Python. `u64` for amounts/nonces/timestamps; `i64` for target_bits
  comparisons where Python uses plain ints.
- Canonical JSON must be BYTE-IDENTICAL to Python
  `json.dumps(obj, sort_keys=True, separators=(",", ":"))` UTF-8.
  Prove it with the txid / block-hash vectors, not by assumption.
- No personal info anywhere in code, docs, comments, or test data. No
  hardcoded secrets. Testnet only.

## Layout

```
rust/
  Cargo.toml            workspace (epochcore + 3 bins)
  README.md             this file
  gen_vectors.py        generates vectors.json from the Python impl
  vectors.json          cross-check ground truth (model/crypto/types/chain)
  crates/
    epochcore/          lib: params, crypto, model, types, chain, wallet,
                        miner, net, rpc (mirrors Python epochcore 1:1)
    epoch-node/         bin: epoch-node CLI
    epoch-miner/        bin: epoch-miner CLI
    epoch-wallet/       bin: epoch-wallet CLI
```

## Fixed dependencies (do NOT add crates without coordinator approval)

- epochcore: `sha2`, `serde` (derive), `serde_json`, `hex`,
  `data-encoding`, `ml-dsa`, `tiny_http`, `ureq`
- bins: `epochcore` (path), `clap` (derive); epoch-node and epoch-miner
  also `ctrlc` (miner addition approved by coordinator 2026-12-08 —
  same crate/version already in `Cargo.lock` via epoch-node)
- If a pinned version does not resolve or an API differs from what you
  expect, STOP and report it to the coordinator. Do not silently swap
  in a different crate.

## Shared API contract (workers MUST agree on these signatures)

```rust
// crypto.rs
pub fn generate_keypair() -> (Vec<u8>, Vec<u8>);            // (pk 1952, sk 4032)
pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String>;
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool;    // never panics
pub fn address_from_pubkey(pk: &[u8]) -> Result<String, String>;
pub const PUBLIC_KEY_SIZE: usize = 1952;
pub const SECRET_KEY_SIZE: usize = 4032;
pub const SIGNATURE_SIZE: usize = 3309;

// model.rs
pub struct Model { pub w1: [[i8; 16]; 8], pub b1: [i32; 8],
                   pub w2: [[i8; 8]; 8],  pub b2: [i32; 8] }
pub fn derive_model(seed: &[u8]) -> Model;
pub fn model_forward(model: &Model, inp: &[u8; 16]) -> [u8; 8];
pub fn epoch_seed(tip_hash: &[u8; 32], epoch: u64) -> [u8; 32];
pub fn puzzle_digest(prev_hash: &str, merkle_root: &str, timestamp: u64,
                     nonce: u64, model: &Model) -> String;   // hex
pub fn check_pow(prev_hash: &str, merkle_root: &str, timestamp: u64,
                 nonce: u64, target_bits: i64, model: &Model) -> bool;
```

## Cross-check vectors (`vectors.json`)

- `model.forward_range16_hex` = `6cf5e954245312f7` (seed = sha256("epoch-0-genesis")).
- `types.genesis_hash` = `b00d45b3…` (full value in the file).
- `real_blocks_m1`: blocks 1, 100, 101 from `.testnet-m1` with header
  fields, puzzle digests, and `check_pow: true` (epoch-correct models).
- `chain_replay`: `.testnet-m1` (9,207 blocks, miner balance
  994,999,998,900 uEPOCH = 9,949.999989 EPOCH) and `.testnet-xnode`
  (2,529 blocks, wallet1 994,399,973,821 / wallet2 600,000,000 uEPOCH).
  CORRECTED 2026-12-08: the generator previously listed both large
  balances 10,000x too high (see `../docs/implementation.md` §10).
  WARNING: `gen_vectors.py` regenerates its fixed keypair randomly on
  every run — never regenerate `vectors.json` wholesale; edit literals
  directly.
- `crypto`: a fixed keypair + address + a Python signature. ML-DSA
  signing is randomized, so sign-compat is proven by cross-verification
  in both directions, never by a fixed signature.

## Milestones and acceptance

- M1 (crypto + model): unit tests pass against every vector in
  `vectors.json` (model weights/forward/digests, crypto verify of the
  Python signature, address formula). A Rust signature must verify in
  Python and vice versa (cross-check script, both directions).
- M2 (types + chain): canonical JSON byte-identical (txid/merkle/block
  hashes match vectors); Rust replays `.testnet-m1` and `.testnet-xnode`
  block for block, accepting every block, with final balances matching
  `vectors.json` exactly.
- M3 (node + P2P + RPC + miner + wallet CLIs): same CLI flags and RPC
  methods as the Python versions; live two-node sync + reorg demo and a
  live cross-node spend, mirroring the Python M2/Phase-2 verifications;
  full Rust test suite ported from `src/test_chain.py` (92 checks) and
  `tests/` (24 checks), all green.

## Worker file ownership (do NOT edit files outside your list)

- crypto + model: `crates/epochcore/src/crypto.rs`, `model.rs`
- types + chain: `crates/epochcore/src/params.rs`, `types.rs`, `chain.rs`
- net + rpc + node: `crates/epochcore/src/net.rs`, `rpc.rs`,
  `crates/epoch-node/src/main.rs`, `crates/epoch-node/Cargo.toml`
- miner + wallet + tests: `crates/epochcore/src/miner.rs`, `wallet.rs`,
  `crates/epoch-miner/src/main.rs`, `crates/epoch-miner/Cargo.toml`,
  `crates/epoch-wallet/src/main.rs`, `crates/epoch-wallet/Cargo.toml`,
  `crates/epochcore/tests/*.rs`
- Shared files (`Cargo.toml` at workspace root, `crates/epochcore/Cargo.toml`,
  `crates/epochcore/src/lib.rs`) are owned by the coordinator. Do NOT edit
  them. Report needed dependency changes to the coordinator.

## Verification evidence (coordinator, 2026-12-08 — all re-run independently)

- Toolchain: rustup stable, cargo/rustc 1.100.1.
- M1: `ml-dsa` 0.1.2 interops with Python pqcrypto both directions
  (Rust signature verifies in Python and vice versa). 25/25 tests
  re-run in a scratch crate (`/tmp/epoch-m1-check`).
- M2: Rust `ChainState` replays `.testnet-m1` (9,207 blocks, 0 rejected,
  tip `ce1efdb0…`, miner 994,999,998,900 uEPOCH) and `.testnet-xnode`
  (2,529 blocks, tip `e80d7636…`, wallet1 994,399,973,821 / wallet2
  600,000,000 uEPOCH). Python-side replay re-confirmed the same values.
- M3a: live two-binary test — A mines 3, B syncs to height 3; B forks
  4 blocks from height 1, A adopts the longer fork over the wire,
  `blocks.jsonl` byte-identical (6 blocks). Verified in `~/epoch-verify`
  (shipped files byte-identical to verified copies).
- Full suite, coordinator run: `cargo test -p epochcore` — lib 51/51,
  `test_chain` 10/10 functions, section counts 8+11+12+15+6+7+4+16+4+9
  = 92/92 checks, `test_crypto_wallet` 10/10, `test_model_miner`
  14/14. Total 85 test functions, 116 integration checks — matches
  Python's 116/116. `cargo build -p epoch-miner -p epoch-wallet` clean.
- `~/epoch-verify` holds M3a's verification copy with shim chain/types
  test doubles — never copy those into the shipped tree; delete once
  this README is accepted.

## Deliberate Python/Rust differences

- Rust ML-DSA signs deterministic (FIPS 204), Python randomized;
  verification identical both ways.
- `types::address_from_pubkey` returns plain `String` (delegates to
  `crypto::address_from_pubkey` and unwraps; wrong-length pubkey is a
  programmer error). Untrusted input uses `crypto::` directly and
  handles the `Err`. Forced by the landed `params.rs` test
  (`address_from_pubkey(&GENESIS_PUBKEY) == GENESIS_ADDRESS`).
- `mine_block` split into `mine_block` + strided `mine_block_from`;
  `stop` is `&AtomicBool`, not `Arc`; `nonce_step == 0` returns `None`
  (Python would loop forever — refused deliberately). Amount parsing
  rejects underscores (Python `Decimal` accepts them).
- `model_seed_for_height` falls back to the genesis-hash seed past
  chain end instead of Python's `IndexError` (a block mined on a wrong
  seed fails PoW validation anyway). `compute_next_bits` /
  `rounded_log2_ratio` panic on invalid input instead of raising
  `ValueError` (same fail-loud semantics). Canonical-JSON floats use
  serde rendering; the consensus path contains no floats (validation
  rejects them first).
- Net/RPC: orphan walk stops on a repeated hash; 16 MiB cap on one
  buffered P2P line; non-string balance args return 0 / `[]`; valid
  JSON non-object body → −32603. `test_cli_with_venv_python_directly`
  omitted (no Rust equivalent).
- Landed call-site contract (differs from the original brief in places;
  the call sites win): `ChainState::new(ChainParams, Option<PathBuf>)`,
  `default_miner_address: Option<String>`, `height() -> u64`,
  `tip_hash() -> Option<String>`, `model_for_height -> Result<Model,
  String>`, `model_seed_for_height -> String`,
  `next_target_bits(Option<u64>) -> i64`, `tip() -> Value`.
- `cargo test -p epochcore net rpc` is not valid cargo syntax (two
  positional filters rejected); run filters separately.

## Bugs found during the port (fixed in the port's own files)

- `test_chain` §3 self-deadlock: `lock(&c).height()` as a `mine_on`
  argument held the non-reentrant `MutexGuard` for the whole call;
  `mine_on` re-locking the same mutex deadlocked silently (0% CPU,
  futex wait, 8+ minutes). Rule in `~/AGENTS.md`: bind locked reads to
  locals first, never `lock()` in call arguments.
- §10 sync race: waited only for `peer_count ≥ 1` (peering ≠ synced);
  now waits for target height like §9.
- `miner.rs` `mine_with_threads` E0373/E0382 closure capture — fixed
  with shared `&` references. `epoch-wallet` `default_value_t` needs
  `Display`; `PathBuf` lacks it → `default_value_os_t`.
- Fixed-port integration tests (§8 19399, §9 19433/19434, §10
  19453/19454/19455) cannot run in two instances concurrently.
