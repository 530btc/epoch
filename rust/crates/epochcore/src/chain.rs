//! ChainState: UTXO set, block/tx validation, reward, difficulty, reorg.
//!
//! Rust port of `epochcore/chain.py` (docs/implementation.md sections
//! 3-4, 6). The Python reference implementation is the spec; behavior
//! here must be bit-identical to it on the same inputs.
//!
//!   - Money: integer uEPOCH. Reward(h) = 5_000_000_000 >> (h //
//!     HALVING_INTERVAL), 0 once halvings >= 33 (see `params.rs`).
//!   - Difficulty: target_bits stored in the block. After each
//!     DIFF_WINDOW blocks: `new_bits = old_bits +
//!     clamp(round(log2(actual/expected)), -1, +1)`, `expected =
//!     DIFF_WINDOW * BLOCK_TIME_TARGET`, `actual =
//!     timestamp(last in window) - timestamp(first in window)`,
//!     clamped to >= 1. Bits in [1, 40]. The log2 rounding is done with
//!     pure integer arithmetic (no floats).
//!   - Block validation: header linkage, target_bits, merkle root,
//!     coinbase amount = reward + fees, every tx valid, PoW via
//!     `crate::model`.
//!   - Tx validation: inputs exist in the UTXO set, UTXO address equals
//!     the address derived from the input pubkey, ML-DSA verify over the
//!     raw txid bytes, fee >= 0, no double-spend within a block.
//!   - Coinbase txid uniqueness: see `crate::types::compute_txid` -- a
//!     coinbase's `"message"` is part of its txid, miners set
//!     `message="height=<height>"`, and validation additionally rejects
//!     a block whose coinbase (txid, 0) is already unspent (BIP30-style).
//!   - Fork choice: longest VALID chain wins (`reorg_to_chain`).
//!   - Storage: append blocks to `<datadir>/blocks.jsonl` (canonical
//!     JSON, one block per line, exactly as Python writes it); rebuild
//!     the UTXO set by replay on startup, so Rust and Python nodes can
//!     read each other's datadirs.
//!
//! Decisions where the spec leaves a gap (mirroring chain.py):
//!   - Genesis is exempt from PoW: its model would be derived from its
//!     own hash (self-referential), so no nonce could satisfy it.
//!     Genesis is instead fixed byte-for-byte and checked by hash
//!     equality.
//!   - target_bits for a block at height h: if h % DIFF_WINDOW == 0
//!     (h > 0) it is recomputed from the window blocks [h-W, h-1];
//!     otherwise it equals the previous block's bits.
//!   - Block timestamps must be >= the previous block's timestamp; no
//!     wall-clock future bound is enforced (testnet timestamps are
//!     synthetic in tests).
//!   - Tx outputs may be any non-negative integer amount; fee = inputs
//!     - outputs must be >= 0. A tx with a zero-amount output is allowed.
//!
//! Rust-specific notes:
//!   - `ChainState::new` takes `ChainParams` by value and
//!     `datadir: Option<PathBuf>`, matching every call site in
//!     `net.rs`, `rpc.rs`, `test_chain.rs` and `epoch-node`.
//!     `default_miner_address` is `Option<String>` (the node CLI sets
//!     it to `Some(addr)`); the task brief's "`String`" shorthand is
//!     superseded by the actual call sites, which assign `Some(...)`.
//!   - `height()` returns `u64` and `tip_hash()` returns
//!     `Option<String>`, again per the call sites.
//!   - `model_for_height` returns `Result<Model, String>`;
//!     `model_seed_for_height` returns a plain `String` (per
//!     `test_chain.rs`, which stores it directly in a template JSON
//!     value). If the requested height is beyond the chain, the seed
//!     falls back to the genesis hash as seed input -- Python would
//!     raise `IndexError` there; a block mined on a wrong seed fails
//!     PoW validation anyway, so the fallback can never admit a bad
//!     block, it only keeps the function total.
//!   - `ChainState::new` panics on a corrupt stored chain (a stored
//!     genesis mismatch or an invalid stored block), mirroring Python
//!     raising `ValueError` from its constructor. Silently resetting
//!     to genesis would discard the user's chain.
//!   - Amount sums inside tx validation use `u128` so a crafted tx
//!     with many large inputs cannot overflow the way a `u64` sum
//!     could; Python ints are unbounded. The returned fee is a `u64`
//!     (a fee above `u64::MAX` is rejected as an overflow, which is
//!     unreachable with real UTXO amounts).

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::model::{check_pow, derive_model, epoch_seed, Model};
use crate::params::{
    block_reward, ChainParams, GENESIS_ADDRESS, GENESIS_MESSAGE, GENESIS_PREV_HASH,
};
use crate::types::{
    block_hash, canonical_json, compute_merkle_root, compute_txid, is_coinbase, make_block,
    make_coinbase, merkle_root,
};

/// One UTXO entry: the owning address and the amount in uEPOCH.
/// Keyed in `ChainState::utxo` by `(txid, vout)` (txid lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq)]
struct UtxoEntry {
    address: String,
    amount: u64,
}

type UtxoMap = HashMap<(String, u64), UtxoEntry>;

/// `as_u64`, but only for non-negative JSON integers. Negative i64 and
/// floats yield `None` (Python's `_is_int` + `< 0` checks reject them).
fn as_nonneg_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// difficulty (integer only)
// ---------------------------------------------------------------------------

/// `round(log2(actual / expected))` using pure integer arithmetic.
///
/// Finds q = floor(log2(a/e)), then rounds up iff (a/e)/2**q >= sqrt(2),
/// i.e. a**2 >= 2 * (e * 2**q)**2 (all integer, q may be negative).
/// Panics if `actual` or `expected` is 0, mirroring Python's
/// `ValueError`. Arithmetic is done in `u128` so the shifts cannot
/// overflow for any timestamp-derived inputs (a real difficulty window
/// spans seconds to years, not 2**63 seconds); a shift that would
/// exceed `u128` is treated as +infinity, which is the correct limit
/// for the comparisons below.
pub fn rounded_log2_ratio(actual: u64, expected: u64) -> i64 {
    if actual == 0 || expected == 0 {
        panic!("rounded_log2_ratio: actual and expected must be > 0");
    }
    let a: u128 = actual as u128;
    let e: u128 = expected as u128;
    // floor(log2(a/e)) via bit lengths, then adjust by direct comparison.
    let q0: i64 = (128 - a.leading_zeros() as i64 - 1) - (128 - e.leading_zeros() as i64 - 1);
    // 2**q <= a/e  <=>  a >= e * 2**q (q>=0) or a * 2**(-q) >= e (q<0).
    // A shift overflowing u128 means the shifted value exceeds any
    // representable number: for q>=0 that makes the comparison false,
    // for q<0 it makes it true.
    fn ge(a: u128, e: u128, q: i64) -> bool {
        if q >= 0 {
            match e.checked_shl(q as u32) {
                Some(v) => a >= v,
                None => false,
            }
        } else {
            match a.checked_shl((-q) as u32) {
                Some(v) => v >= e,
                None => true,
            }
        }
    }
    let mut q = q0;
    while !ge(a, e, q) {
        q -= 1;
    }
    while ge(a, e, q + 1) {
        q += 1;
    }
    // round: (a/e) / 2**q >= sqrt(2)  <=>  a**2 >= 2 * e**2 * 2**(2q).
    let round_up = if q >= 0 {
        let rhs = match 2u128
            .checked_mul(e)
            .and_then(|v| v.checked_mul(e))
            .and_then(|v| v.checked_mul(1u128.checked_shl((2 * q) as u32)?))
        {
            Some(v) => v,
            None => return q, // rhs overflows u128: a**2 can never reach it
        };
        a.checked_mul(a).map(|lhs| lhs >= rhs).unwrap_or(false)
    } else {
        let rhs = match 2u128.checked_mul(e).and_then(|v| v.checked_mul(e)) {
            Some(v) => v,
            None => {
                // rhs > u128::MAX: lhs (a**2 << -2q) can only reach it
                // if its own shift overflows too; in that corner both
                // sides exceed u128 and the exact comparison needs
                // wider ints (needs e >= 2**63 seconds -- unreachable
                // for real timestamps). Report "no round-up".
                return q;
            }
        };
        match a
            .checked_mul(a)
            .and_then(|v| v.checked_shl((-2 * q) as u32))
        {
            Some(lhs) => lhs >= rhs,
            None => true, // lhs overflows u128: it exceeds any finite rhs
        }
    };
    if round_up {
        q + 1
    } else {
        q
    }
}

/// target_bits for the block at `next_height` given `blocks` (indexed
/// by height, tip = `blocks[next_height - 1]`). Panics on a chain that
/// does not reach `next_height - 1` or a malformed window, mirroring
/// Python's `ValueError`/`KeyError` in the same cases.
pub fn compute_next_bits(params: &ChainParams, blocks: &[Value], next_height: u64) -> i64 {
    if next_height == 0 {
        return params.initial_bits;
    }
    if blocks.is_empty() || next_height - 1 >= blocks.len() as u64 {
        panic!("compute_next_bits: blocks do not reach next_height - 1");
    }
    let tip_bits = blocks[(next_height - 1) as usize]["target_bits"]
        .as_i64()
        .expect("compute_next_bits: tip block has no integer target_bits");
    if next_height % params.diff_window != 0 {
        return tip_bits;
    }
    let start = (next_height - params.diff_window) as usize;
    let window = &blocks[start..next_height as usize];
    if window.len() as u64 != params.diff_window {
        panic!("compute_next_bits: difficulty window incomplete");
    }
    let first_ts = window[0]["timestamp"]
        .as_u64()
        .expect("compute_next_bits: window block has no integer timestamp");
    let last_ts = window[window.len() - 1]["timestamp"]
        .as_u64()
        .expect("compute_next_bits: window block has no integer timestamp");
    let actual = last_ts.saturating_sub(first_ts).max(1);
    let delta = rounded_log2_ratio(actual, params.expected_window_seconds());
    let delta = delta.clamp(-1, 1);
    (tip_bits + delta).clamp(1, 40)
}

// ---------------------------------------------------------------------------
// genesis
// ---------------------------------------------------------------------------

/// The fixed genesis block for `params`.
pub fn make_genesis_block(p: &ChainParams) -> Value {
    let coinbase = make_coinbase(GENESIS_ADDRESS, block_reward(p, 0), Some(GENESIS_MESSAGE));
    make_block(
        0,
        GENESIS_PREV_HASH,
        p.genesis_time,
        vec![coinbase],
        0,
        p.initial_bits,
    )
}

// ---------------------------------------------------------------------------
// ChainState
// ---------------------------------------------------------------------------

/// In-memory chain + UTXO set, optionally persisted to
/// `<datadir>/blocks.jsonl`.
pub struct ChainState {
    /// Consensus parameters (testnet by default).
    pub params: ChainParams,
    /// Blocks indexed by height; `blocks[0]` is the genesis block.
    pub blocks: Vec<Value>,
    /// Block hash (lowercase hex) -> height.
    pub block_by_hash: HashMap<String, usize>,
    /// Mempool: txid (lowercase hex) -> tx.
    pub mempool: HashMap<String, Value>,
    /// Default miner address for `getblocktemplate` (node `--mine-to`).
    pub default_miner_address: Option<String>,
    /// UTXO set, keyed by (txid, vout). Private: use `get_balance` /
    /// `list_unspent` / `validate_tx`.
    utxo: UtxoMap,
    /// Data directory for `blocks.jsonl`, or `None` (memory only).
    datadir: Option<PathBuf>,
}

impl ChainState {
    /// Create a chain. With a datadir, an existing non-empty
    /// `blocks.jsonl` is replayed (panicking on a corrupt stored chain,
    /// mirroring Python raising `ValueError`); otherwise genesis is
    /// written. Without a datadir, the chain is genesis-only in memory.
    pub fn new(params: ChainParams, datadir: Option<PathBuf>) -> Self {
        let mut chain = ChainState {
            params,
            blocks: Vec::new(),
            block_by_hash: HashMap::new(),
            mempool: HashMap::new(),
            default_miner_address: None,
            utxo: HashMap::new(),
            datadir: None,
        };
        match &datadir {
            Some(dir) => {
                chain.datadir = Some(dir.clone());
                if let Err(e) = std::fs::create_dir_all(dir) {
                    panic!(
                        "ChainState::new: cannot create datadir {}: {}",
                        dir.display(),
                        e
                    );
                }
                let path = chain.blocks_path();
                let needs_genesis = match std::fs::metadata(&path) {
                    Ok(meta) => meta.len() == 0,
                    Err(_) => true,
                };
                if needs_genesis {
                    let genesis = make_genesis_block(&chain.params);
                    chain.apply_genesis(genesis.clone());
                    chain.append_to_file(&genesis);
                } else {
                    chain.load_from_file(&path);
                }
            }
            None => {
                let genesis = make_genesis_block(&chain.params);
                chain.apply_genesis(genesis);
            }
        }
        chain
    }

    // ------------------------------------------------------------ properties
    /// Height of the tip (genesis = 0).
    pub fn height(&self) -> u64 {
        (self.blocks.len() - 1) as u64
    }

    /// The tip block.
    pub fn tip(&self) -> Value {
        self.blocks.last().cloned().unwrap_or(Value::Null)
    }

    /// Hash of the tip block, or `None` if the tip is unhashable
    /// (unreachable for a chain built by this module).
    pub fn tip_hash(&self) -> Option<String> {
        self.blocks.last().and_then(|b| block_hash(b).ok())
    }

    /// Block by height (JSON number) or by hash (JSON string).
    /// A numeric string is treated as a hash, matching Python (only a
    /// real int indexes by height).
    pub fn get_block(&self, height_or_hash: &Value) -> Option<Value> {
        match height_or_hash {
            Value::Number(n) => {
                let h = n.as_u64()?;
                self.blocks.get(h as usize).cloned()
            }
            Value::String(s) => {
                let h = self.block_by_hash.get(s)?;
                self.blocks.get(*h).cloned()
            }
            _ => None,
        }
    }

    /// Balance of `address` in uEPOCH (sum of its UTXOs).
    pub fn get_balance(&self, address: &str) -> u64 {
        self.utxo
            .values()
            .filter(|e| e.address == address)
            .map(|e| e.amount)
            .sum()
    }

    /// UTXOs owned by `address`: `[{"txid", "vout", "amount",
    /// "address"}]`, sorted by (txid, vout) for determinism.
    pub fn list_unspent(&self, address: &str) -> Vec<Value> {
        let mut out: Vec<Value> = self
            .utxo
            .iter()
            .filter(|(_, e)| e.address == address)
            .map(|((txid, vout), e)| {
                json!({"txid": txid, "vout": vout, "amount": e.amount, "address": e.address})
            })
            .collect();
        out.sort_by(|a, b| {
            let ka = (
                a["txid"].as_str().unwrap_or(""),
                a["vout"].as_u64().unwrap_or(0),
            );
            let kb = (
                b["txid"].as_str().unwrap_or(""),
                b["vout"].as_u64().unwrap_or(0),
            );
            ka.cmp(&kb)
        });
        out
    }

    // ------------------------------------------------------------ persistence
    fn blocks_path(&self) -> PathBuf {
        self.datadir
            .as_ref()
            .expect("blocks_path called without a datadir")
            .join("blocks.jsonl")
    }

    fn append_to_file(&self, block: &Value) {
        let Some(_) = &self.datadir else {
            return;
        };
        let path = self.blocks_path();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("cannot append to {}: {}", path.display(), e));
        writeln!(f, "{}", canonical_json(block))
            .unwrap_or_else(|e| panic!("cannot append to {}: {}", path.display(), e));
    }

    fn rewrite_file(&self) {
        let Some(_) = &self.datadir else {
            return;
        };
        let path = self.blocks_path();
        let tmp = path.with_extension("jsonl.tmp");
        {
            let mut f = std::fs::File::create(&tmp)
                .unwrap_or_else(|e| panic!("cannot write {}: {}", tmp.display(), e));
            for b in &self.blocks {
                writeln!(f, "{}", canonical_json(b))
                    .unwrap_or_else(|e| panic!("cannot write {}: {}", tmp.display(), e));
            }
        }
        std::fs::rename(&tmp, &path)
            .unwrap_or_else(|e| panic!("cannot replace {}: {}", path.display(), e));
    }

    fn load_from_file(&mut self, path: &Path) {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.is_empty() {
            panic!("blocks.jsonl is empty");
        }
        let genesis: Value = serde_json::from_str(lines[0])
            .unwrap_or_else(|e| panic!("stored genesis block is not valid JSON: {}", e));
        let expected = block_hash(&make_genesis_block(&self.params)).unwrap_or_default();
        if block_hash(&genesis).unwrap_or_default() != expected {
            panic!("stored genesis block does not match expected genesis");
        }
        self.apply_genesis(genesis);
        for line in &lines[1..] {
            let block: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("stored block is not valid JSON: {}", e));
            let h = block.get("height").and_then(|v| v.as_u64());
            let (ok, err) = self.add_block_inner(block, false);
            if !ok {
                panic!(
                    "stored block at height {:?} invalid: {}",
                    h,
                    err.unwrap_or_default()
                );
            }
        }
    }

    // ------------------------------------------------------------ model / PoW
    /// Seed input hash for the model of `height`: the genesis hash for
    /// epoch 0, else the hash of the last block of the previous epoch.
    /// Returns `Err` if the chain does not reach that block.
    fn seed_input_for_height(&self, height: u64) -> Result<[u8; 32], String> {
        let epoch = height / self.params.diff_window;
        let hash_hex = if epoch == 0 {
            block_hash(&self.blocks[0]).map_err(|e| format!("genesis unhashable: {}", e))?
        } else {
            let idx = (epoch * self.params.diff_window - 1) as usize;
            let block = self
                .blocks
                .get(idx)
                .ok_or_else(|| format!("chain does not reach block {}", idx))?;
            block_hash(block).map_err(|e| format!("block {} unhashable: {}", idx, e))?
        };
        hex::decode(&hash_hex)
            .map_err(|e| format!("block hash is not hex: {}", e))?
            .try_into()
            .map_err(|_| "block hash is not 32 bytes".to_string())
    }

    /// Model for mining/validating a block at `height`.
    ///
    /// epoch = height // DIFF_WINDOW; seed = epoch_seed(hash of the
    /// last block of the previous epoch) -- for epoch 0, the genesis
    /// block hash.
    pub fn model_for_height(&self, height: u64) -> Result<Model, String> {
        let epoch = height / self.params.diff_window;
        let seed_input = self.seed_input_for_height(height)?;
        Ok(derive_model(&epoch_seed(&seed_input, epoch)))
    }

    /// Hex model seed for a block at `height` (the seed the miner
    /// needs; see `model_for_height`). Falls back to the genesis hash
    /// as seed input if the height is beyond the chain (see module
    /// docs); the returned seed is always 64 hex chars.
    pub fn model_seed_for_height(&self, height: u64) -> String {
        let epoch = height / self.params.diff_window;
        let seed_input = self.seed_input_for_height(height).unwrap_or_else(|_| {
            block_hash(&self.blocks[0])
                .ok()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .unwrap_or([0u8; 32])
        });
        hex::encode(epoch_seed(&seed_input, epoch))
    }

    /// PoW check for a block (genesis is exempt -- see `validate_block`).
    /// Returns `(true, None)` on success, `(false, Some(reason))` on
    /// failure. A malformed header fails closed.
    fn check_pow(&self, block: &Value) -> (bool, Option<String>) {
        let height = match block.get("height").and_then(as_nonneg_u64) {
            Some(h) => h,
            None => {
                return (
                    false,
                    Some("PoW check failed: block has no integer height".into()),
                )
            }
        };
        let model = match self.model_for_height(height) {
            Ok(m) => m,
            Err(e) => return (false, Some(format!("PoW check failed: {}", e))),
        };
        let prev_hash = match block.get("prev_hash").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => {
                return (
                    false,
                    Some("PoW check failed: block has no prev_hash".into()),
                )
            }
        };
        let merkle_root_str = match block.get("merkle_root").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => {
                return (
                    false,
                    Some("PoW check failed: block has no merkle_root".into()),
                )
            }
        };
        let timestamp = match block.get("timestamp").and_then(as_nonneg_u64) {
            Some(t) => t,
            None => {
                return (
                    false,
                    Some("PoW check failed: block has no integer timestamp".into()),
                )
            }
        };
        let nonce = match block.get("nonce").and_then(as_nonneg_u64) {
            Some(n) => n,
            None => {
                return (
                    false,
                    Some("PoW check failed: block has no integer nonce".into()),
                )
            }
        };
        let target_bits = match block.get("target_bits").and_then(|v| v.as_i64()) {
            Some(b) => b,
            None => {
                return (
                    false,
                    Some("PoW check failed: block has no integer target_bits".into()),
                )
            }
        };
        if check_pow(
            prev_hash,
            merkle_root_str,
            timestamp,
            nonce,
            target_bits,
            &model,
        ) {
            (true, None)
        } else {
            (
                false,
                Some("proof of work below target not met".to_string()),
            )
        }
    }

    // ------------------------------------------------------------ tx validation
    /// Validate a non-coinbase tx against `utxo` (default: live set).
    /// Returns `(ok, error, fee)`. Does NOT mutate anything.
    /// This is the public form (live UTXO set, no extra spent inputs),
    /// mirroring Python's `validate_tx(tx)`.
    pub fn validate_tx(&self, tx: &Value) -> (bool, Option<String>, u64) {
        let spent: HashSet<(String, u64)> = HashSet::new();
        self.validate_tx_against(tx, &self.utxo, &spent)
    }

    fn validate_tx_against(
        &self,
        tx: &Value,
        utxo: &UtxoMap,
        spent_extra: &HashSet<(String, u64)>,
    ) -> (bool, Option<String>, u64) {
        if !tx.is_object() {
            return (false, Some("tx is not an object".to_string()), 0);
        }
        if is_coinbase(tx) {
            return (
                false,
                Some("coinbase tx passed to validate_tx".to_string()),
                0,
            );
        }
        let inputs = match tx.get("inputs").and_then(|v| v.as_array()) {
            Some(items) if !items.is_empty() => items,
            _ => return (false, Some("tx has no inputs".to_string()), 0),
        };
        let outputs = match tx.get("outputs").and_then(|v| v.as_array()) {
            Some(items) if !items.is_empty() => items,
            _ => return (false, Some("tx has no outputs".to_string()), 0),
        };
        let txid = match compute_txid(tx) {
            Ok(t) => t,
            Err(e) => return (false, Some(format!("txid computation failed: {}", e)), 0),
        };
        let txid_bytes = match hex::decode(&txid) {
            Ok(b) => b,
            Err(e) => return (false, Some(format!("txid is not hex: {}", e)), 0),
        };
        let mut seen_inputs: HashSet<(String, u64)> = HashSet::new();
        let mut total_in: u128 = 0;
        for inp in inputs {
            if !inp.is_object() {
                return (false, Some("input is not an object".to_string()), 0);
            }
            let itxid = inp.get("txid").and_then(|v| v.as_str());
            let vout = inp.get("vout").and_then(as_nonneg_u64);
            let (Some(itxid), Some(vout)) = (itxid, vout) else {
                return (false, Some("input has bad txid/vout".to_string()), 0);
            };
            if !is_hex64(itxid) {
                return (false, Some("input has bad txid/vout".to_string()), 0);
            }
            let key = (itxid.to_lowercase(), vout);
            if seen_inputs.contains(&key) {
                return (false, Some("duplicate input within tx".to_string()), 0);
            }
            seen_inputs.insert(key.clone());
            if spent_extra.contains(&key) {
                return (
                    false,
                    Some("input already spent (in-block double-spend)".to_string()),
                    0,
                );
            }
            let entry = match utxo.get(&key) {
                Some(e) => e,
                None => {
                    return (
                        false,
                        Some(format!("input {}:{} not in UTXO set", itxid, vout)),
                        0,
                    )
                }
            };
            let pubkey_hex = inp.get("pubkey").and_then(|v| v.as_str());
            let sig_hex = inp.get("sig").and_then(|v| v.as_str());
            let (Some(pubkey_hex), Some(sig_hex)) = (pubkey_hex, sig_hex) else {
                return (false, Some("input missing pubkey/sig".to_string()), 0);
            };
            let pubkey = match hex::decode(pubkey_hex) {
                Ok(b) => b,
                Err(_) => return (false, Some("pubkey/sig are not valid hex".to_string()), 0),
            };
            let sig = match hex::decode(sig_hex) {
                Ok(b) => b,
                Err(_) => return (false, Some("pubkey/sig are not valid hex".to_string()), 0),
            };
            let addr = match crate::crypto::address_from_pubkey(&pubkey) {
                Ok(a) => a,
                Err(e) => return (false, Some(format!("address derivation failed: {}", e)), 0),
            };
            if addr != entry.address {
                return (
                    false,
                    Some("pubkey does not match UTXO address".to_string()),
                    0,
                );
            }
            if !crate::crypto::verify(&pubkey, &txid_bytes, &sig) {
                return (false, Some("signature verification failed".to_string()), 0);
            }
            total_in += entry.amount as u128;
        }
        let mut total_out: u128 = 0;
        for out in outputs {
            if !out.is_object() {
                return (false, Some("output is not an object".to_string()), 0);
            }
            match out.get("address").and_then(|v| v.as_str()) {
                Some(a) if !a.is_empty() => {}
                _ => return (false, Some("output has bad address".to_string()), 0),
            }
            let amount = match out.get("amount").and_then(as_nonneg_u64) {
                Some(a) => a,
                None => return (false, Some("output has bad amount".to_string()), 0),
            };
            total_out += amount as u128;
        }
        if total_out > total_in {
            return (
                false,
                Some("outputs exceed inputs (negative fee)".to_string()),
                0,
            );
        }
        let fee = total_in - total_out;
        match u64::try_from(fee) {
            Ok(f) => (true, None, f),
            Err(_) => (false, Some("fee overflows u64".to_string()), 0),
        }
    }

    // ------------------------------------------------------------ block validation
    /// target_bits for the next block (`next_height` defaults to the
    /// height after the tip).
    pub fn next_target_bits(&self, next_height: Option<u64>) -> i64 {
        let h = next_height.unwrap_or(self.blocks.len() as u64);
        compute_next_bits(&self.params, &self.blocks, h)
    }

    /// Full block validation against the current tip. Returns
    /// `(ok, error)`. Does NOT mutate anything.
    pub fn validate_block(&self, block: &Value) -> (bool, Option<String>) {
        if !block.is_object() {
            return (false, Some("block is not an object".to_string()));
        }
        for field in [
            "height",
            "prev_hash",
            "timestamp",
            "merkle_root",
            "nonce",
            "target_bits",
            "txs",
        ] {
            if block.get(field).is_none() {
                return (false, Some(format!("block missing field {}", field)));
            }
        }
        let height = match block.get("height").and_then(as_nonneg_u64) {
            Some(h) => h,
            None => return (false, Some("block has bad height".to_string())),
        };
        if self.blocks.is_empty() {
            return (false, Some("chain has no genesis".to_string()));
        }
        if height == 0 {
            // Genesis is fixed; only an exact match is valid.
            let expected = make_genesis_block(&self.params);
            match (block_hash(block), block_hash(&expected)) {
                (Ok(h), Ok(e)) if h == e => return (true, None),
                _ => {
                    return (
                        false,
                        Some("genesis block does not match expected genesis".to_string()),
                    )
                }
            }
        }
        if height != self.blocks.len() as u64 {
            return (
                false,
                Some(format!(
                    "block height {} != expected {}",
                    height,
                    self.blocks.len()
                )),
            );
        }
        let prev = &self.blocks[self.blocks.len() - 1];
        let prev_hash = match block_hash(prev) {
            Ok(h) => h,
            Err(e) => return (false, Some(format!("tip unhashable: {}", e))),
        };
        if block.get("prev_hash").and_then(|v| v.as_str()) != Some(prev_hash.as_str()) {
            return (false, Some("prev_hash does not match tip".to_string()));
        }
        let prev_ts = prev.get("timestamp").and_then(as_nonneg_u64).unwrap_or(0);
        let timestamp = match block.get("timestamp").and_then(as_nonneg_u64) {
            Some(t) => t,
            None => {
                return (
                    false,
                    Some("timestamp is before previous block".to_string()),
                )
            }
        };
        if timestamp < prev_ts {
            return (
                false,
                Some("timestamp is before previous block".to_string()),
            );
        }
        let target_bits = match block.get("target_bits").and_then(|v| v.as_i64()) {
            Some(b) => b,
            None => return (false, Some("target_bits is not an integer".to_string())),
        };
        let expected_bits = self.next_target_bits(Some(height));
        if target_bits != expected_bits {
            return (
                false,
                Some(format!(
                    "target_bits {} != expected {}",
                    target_bits, expected_bits
                )),
            );
        }
        let merkle_root_str = match block.get("merkle_root").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return (false, Some("merkle_root is not 64 hex chars".to_string())),
        };
        if !is_hex64(merkle_root_str) {
            return (false, Some("merkle_root is not 64 hex chars".to_string()));
        }
        let txs = match block.get("txs").and_then(|v| v.as_array()) {
            Some(t) if !t.is_empty() => t,
            _ => return (false, Some("block has no transactions".to_string())),
        };
        match compute_merkle_root(block) {
            Ok(root) if root == merkle_root_str.to_lowercase() => {}
            Ok(_) => return (false, Some("merkle_root mismatch".to_string())),
            Err(e) => return (false, Some(format!("merkle computation failed: {}", e))),
        }
        let coinbase = &txs[0];
        if !is_coinbase(coinbase) {
            return (false, Some("first tx is not coinbase".to_string()));
        }
        let cb_outputs = match coinbase.get("outputs").and_then(|v| v.as_array()) {
            Some(o) if o.len() == 1 => o,
            _ => {
                return (
                    false,
                    Some("coinbase must have exactly one output".to_string()),
                )
            }
        };
        let cb_amount = match cb_outputs[0].get("amount").and_then(as_nonneg_u64) {
            Some(a) => a,
            None => return (false, Some("coinbase has bad amount".to_string())),
        };
        // BIP30-style: a coinbase output must not collide with an
        // already-unspent output of the same (txid, vout). Compliant
        // miners set message="height=<height>", so their coinbase txids
        // are unique; this guards against message-less duplicates.
        let cb_txid = match compute_txid(coinbase) {
            Ok(t) => t,
            Err(e) => {
                return (
                    false,
                    Some(format!("coinbase txid computation failed: {}", e)),
                )
            }
        };
        if self.utxo.contains_key(&(cb_txid.clone(), 0)) {
            return (
                false,
                Some("coinbase txid already unspent (duplicate coinbase)".to_string()),
            );
        }
        // Validate non-coinbase txs sequentially against a working UTXO copy.
        let mut working_utxo = self.utxo.clone();
        let mut spent: HashSet<(String, u64)> = HashSet::new();
        let mut total_fees: u128 = 0;
        let mut seen_txids: HashSet<String> = HashSet::new();
        for tx in &txs[1..] {
            if is_coinbase(tx) {
                return (false, Some("coinbase tx in non-first position".to_string()));
            }
            let txid = match compute_txid(tx) {
                Ok(t) => t,
                Err(e) => return (false, Some(format!("txid computation failed: {}", e))),
            };
            if seen_txids.contains(&txid) {
                return (false, Some("duplicate tx in block".to_string()));
            }
            seen_txids.insert(txid.clone());
            let (ok, err, fee) = self.validate_tx_against(tx, &working_utxo, &spent);
            if !ok {
                return (
                    false,
                    Some(format!(
                        "invalid tx {}...: {}",
                        &txid[..16.min(txid.len())],
                        err.unwrap_or_default()
                    )),
                );
            }
            total_fees += fee as u128;
            for inp in tx
                .get("inputs")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                let key = (
                    inp.get("txid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_lowercase(),
                    inp.get("vout").and_then(as_nonneg_u64).unwrap_or(0),
                );
                spent.insert(key.clone());
                working_utxo.remove(&key);
            }
            for (vout, out) in tx
                .get("outputs")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .enumerate()
            {
                working_utxo.insert(
                    (txid.clone(), vout as u64),
                    UtxoEntry {
                        address: out
                            .get("address")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        amount: out.get("amount").and_then(as_nonneg_u64).unwrap_or(0),
                    },
                );
            }
        }
        let reward = block_reward(&self.params, height);
        let expected_cb = reward as u128 + total_fees;
        if cb_amount as u128 != expected_cb {
            return (
                false,
                Some(format!(
                    "coinbase amount {} != reward {} + fees {} = {}",
                    cb_amount, reward, total_fees, expected_cb
                )),
            );
        }
        // PoW last (most expensive check).
        self.check_pow(block)
    }

    // ------------------------------------------------------------ apply / add
    fn apply_genesis(&mut self, genesis: Value) {
        self.blocks = vec![genesis.clone()];
        self.block_by_hash = HashMap::new();
        if let Ok(h) = block_hash(&genesis) {
            self.block_by_hash.insert(h, 0);
        }
        self.utxo = HashMap::new();
        self.apply_tx_outputs(&genesis["txs"][0]);
    }

    fn apply_tx_outputs(&mut self, tx: &Value) {
        let Ok(txid) = compute_txid(tx) else {
            return;
        };
        if let Some(outputs) = tx.get("outputs").and_then(|v| v.as_array()) {
            for (vout, out) in outputs.iter().enumerate() {
                let address = out
                    .get("address")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let amount = out.get("amount").and_then(as_nonneg_u64).unwrap_or(0);
                self.utxo
                    .insert((txid.clone(), vout as u64), UtxoEntry { address, amount });
            }
        }
    }

    fn apply_block(&mut self, block: &Value) {
        if let Some(txs) = block.get("txs").and_then(|v| v.as_array()) {
            for tx in txs {
                if !is_coinbase(tx) {
                    if let Some(inputs) = tx.get("inputs").and_then(|v| v.as_array()) {
                        for inp in inputs {
                            let key = (
                                inp.get("txid")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_lowercase(),
                                inp.get("vout").and_then(as_nonneg_u64).unwrap_or(0),
                            );
                            self.utxo.remove(&key);
                        }
                    }
                }
                self.apply_tx_outputs(tx);
            }
            // Drop confirmed mempool txs.
            let confirmed: HashSet<String> =
                txs.iter().filter_map(|tx| compute_txid(tx).ok()).collect();
            self.mempool.retain(|txid, _| !confirmed.contains(txid));
        }
        if let Ok(h) = block_hash(block) {
            self.block_by_hash.insert(h, self.blocks.len());
        }
        self.blocks.push(block.clone());
    }

    /// Validate and append `block`, persisting it to `blocks.jsonl`
    /// when this chain has a datadir. Returns `(ok, error)`.
    pub fn add_block(&mut self, block: Value) -> (bool, Option<String>) {
        self.add_block_inner(block, true)
    }

    fn add_block_inner(&mut self, block: Value, persist: bool) -> (bool, Option<String>) {
        let (ok, err) = self.validate_block(&block);
        if !ok {
            return (false, err);
        }
        self.apply_block(&block);
        if persist {
            self.append_to_file(&block);
        }
        (true, None)
    }

    // ------------------------------------------------------------ reorg
    /// Replace the tip with `candidate_blocks` (a FULL chain from
    /// genesis) iff it is longer than ours and every block validates.
    /// Rebuilds the UTXO set from the new chain. Returns `(ok, error)`.
    pub fn reorg_to_chain(&mut self, candidate_blocks: Vec<Value>) -> (bool, Option<String>) {
        if candidate_blocks.is_empty() {
            return (false, Some("candidate chain is empty".to_string()));
        }
        if candidate_blocks.len() <= self.blocks.len() {
            return (false, Some("candidate chain is not longer".to_string()));
        }
        let expected_genesis = block_hash(&make_genesis_block(&self.params)).unwrap_or_default();
        if block_hash(&candidate_blocks[0]).unwrap_or_default() != expected_genesis {
            return (false, Some("candidate genesis does not match".to_string()));
        }
        let mut temp = ChainState::new(self.params, None);
        for block in &candidate_blocks[1..] {
            let (ok, err) = temp.add_block_inner(block.clone(), false);
            if !ok {
                return (
                    false,
                    Some(format!(
                        "fork block {:?}: {}",
                        block.get("height").and_then(as_nonneg_u64),
                        err.unwrap_or_default()
                    )),
                );
            }
        }
        // Valid and longer: adopt it.
        self.blocks = temp.blocks;
        self.block_by_hash = temp.block_by_hash;
        self.utxo = temp.utxo;
        // Prune mempool: drop confirmed txs and txs no longer valid.
        let mempool_txids: Vec<String> = self.mempool.keys().cloned().collect();
        for txid in mempool_txids {
            let Some(tx) = self.mempool.get(&txid).cloned() else {
                continue;
            };
            let (ok, _, _) = self.validate_tx(&tx);
            if !ok {
                self.mempool.remove(&txid);
            }
        }
        self.rewrite_file();
        (true, None)
    }

    // ------------------------------------------------------------ mempool / template
    /// Validate a tx against the live UTXO set + mempool and, if valid,
    /// add it. Returns `(ok, error, txid)`.
    pub fn add_to_mempool(&mut self, tx: Value) -> (bool, Option<String>, Option<String>) {
        if is_coinbase(&tx) {
            return (
                false,
                Some("coinbase tx cannot enter the mempool".to_string()),
                None,
            );
        }
        let txid = match compute_txid(&tx) {
            Ok(t) => t,
            Err(e) => return (false, Some(format!("txid computation failed: {}", e)), None),
        };
        if self.mempool.contains_key(&txid) {
            return (false, Some("tx already in mempool".to_string()), Some(txid));
        }
        let mut spent_in_mempool: HashSet<(String, u64)> = HashSet::new();
        for mtx in self.mempool.values() {
            if let Some(inputs) = mtx.get("inputs").and_then(|v| v.as_array()) {
                for inp in inputs {
                    spent_in_mempool.insert((
                        inp.get("txid")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_lowercase(),
                        inp.get("vout").and_then(as_nonneg_u64).unwrap_or(0),
                    ));
                }
            }
        }
        let (ok, err, _fee) = self.validate_tx_against(&tx, &self.utxo, &spent_in_mempool);
        if !ok {
            return (false, err, Some(txid));
        }
        self.mempool.insert(txid.clone(), tx);
        (true, None, Some(txid))
    }

    /// Template for the next block. `txs` are the selected mempool txs
    /// (non-coinbase); the coinbase tx itself is also returned as
    /// `coinbase_tx` (extra field, not in the spec's minimal template)
    /// so a miner need not rebuild it. The miner address defaults to
    /// the node's `--mine-to` address, else the genesis address
    /// (unspendable placeholder). Also returns `model_seed` (hex) for
    /// the miner.
    pub fn getblocktemplate(&self, address: Option<&str>) -> Value {
        let height = self.blocks.len() as u64;
        let prev_hash = self.tip_hash().unwrap_or_default();
        let target_bits = self.next_target_bits(Some(height));
        let tip_ts = self
            .blocks
            .last()
            .and_then(|b| b.get("timestamp"))
            .and_then(as_nonneg_u64)
            .unwrap_or(0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let timestamp = now.max(tip_ts);
        // Select mempool txs that are still valid, in txid order.
        let mut working_utxo = self.utxo.clone();
        let mut spent: HashSet<(String, u64)> = HashSet::new();
        let mut selected: Vec<Value> = Vec::new();
        let mut total_fees: u128 = 0;
        let mut txids: Vec<String> = self.mempool.keys().cloned().collect();
        txids.sort();
        for txid in txids {
            let Some(tx) = self.mempool.get(&txid).cloned() else {
                continue;
            };
            let (ok, _err, fee) = self.validate_tx_against(&tx, &working_utxo, &spent);
            if !ok {
                continue;
            }
            selected.push(tx.clone());
            total_fees += fee as u128;
            if let Some(inputs) = tx.get("inputs").and_then(|v| v.as_array()) {
                for inp in inputs {
                    let key = (
                        inp.get("txid")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_lowercase(),
                        inp.get("vout").and_then(as_nonneg_u64).unwrap_or(0),
                    );
                    spent.insert(key.clone());
                    working_utxo.remove(&key);
                }
            }
            if let Some(outputs) = tx.get("outputs").and_then(|v| v.as_array()) {
                for (vout, out) in outputs.iter().enumerate() {
                    working_utxo.insert(
                        (txid.clone(), vout as u64),
                        UtxoEntry {
                            address: out
                                .get("address")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            amount: out.get("amount").and_then(as_nonneg_u64).unwrap_or(0),
                        },
                    );
                }
            }
        }
        let coinbase_value = block_reward(&self.params, height) as u128 + total_fees;
        let coinbase_value = u64::try_from(coinbase_value).unwrap_or(u64::MAX);
        let miner_address = address
            .map(|s| s.to_string())
            .or_else(|| self.default_miner_address.clone())
            .unwrap_or_else(|| GENESIS_ADDRESS.to_string());
        // message="height=<height>" makes this coinbase's txid unique
        // per block (see types.compute_txid); the miner rebuilds the
        // identical coinbase from (address, coinbase_value, height),
        // so this template's merkle_root matches the mined block's.
        let coinbase_tx = make_coinbase(
            &miner_address,
            coinbase_value,
            Some(&format!("height={}", height)),
        );
        let mut all_txs = vec![coinbase_tx.clone()];
        all_txs.extend(selected.iter().cloned());
        let root = merkle_root(
            &all_txs
                .iter()
                .map(|tx| compute_txid(tx).unwrap_or_default())
                .collect::<Vec<String>>(),
        );
        json!({
            "height": height,
            "prev_hash": prev_hash,
            "merkle_root": root,
            "timestamp": timestamp,
            "target_bits": target_bits,
            "coinbase_value": coinbase_value,
            "txs": selected,
            "coinbase_tx": coinbase_tx,
            "model_seed": self.model_seed_for_height(height),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{GENESIS_ADDRESS, TESTNET};
    use sha2::{Digest, Sha256};
    use std::io::Read;

    fn new_chain() -> ChainState {
        ChainState::new(TESTNET, None)
    }

    #[test]
    fn genesis_matches_vectors() {
        let c = new_chain();
        assert_eq!(c.height(), 0);
        assert_eq!(
            c.tip_hash().unwrap(),
            "b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8"
        );
        assert_eq!(c.get_balance(GENESIS_ADDRESS), 5_000_000_000);
        assert_eq!(c.blocks.len(), 1);
        assert_eq!(c.block_by_hash.len(), 1);
        // Genesis validates against itself.
        let genesis = c.blocks[0].clone();
        assert!(c.validate_block(&genesis).0);
        // get_block by height and by hash.
        assert_eq!(c.get_block(&json!(0)).unwrap(), genesis);
        assert_eq!(
            c.get_block(&Value::String(c.tip_hash().unwrap())).unwrap(),
            genesis
        );
        assert!(c.get_block(&json!(1)).is_none());
        assert!(c.get_block(&json!("ff".repeat(32))).is_none());
    }

    #[test]
    fn rounded_log2_ratio_matches_python_vectors() {
        // From test_chain.py section 4 (Python rounded_log2_ratio).
        assert_eq!(rounded_log2_ratio(200, 200), 0);
        assert_eq!(rounded_log2_ratio(400, 200), 1);
        assert_eq!(rounded_log2_ratio(100, 200), -1);
        assert_eq!(rounded_log2_ratio(19, 200), -3);
        assert_eq!(rounded_log2_ratio(1900, 200), 3);
        assert_eq!(rounded_log2_ratio(190, 200), 0);
        assert_eq!(rounded_log2_ratio(3, 2), 1);
        assert_eq!(rounded_log2_ratio(7, 5), 0);
        // Boundary: ratio just above sqrt(2) rounds up (verified
        // against Python's rounded_log2_ratio, which returns 1 here).
        assert_eq!(rounded_log2_ratio(14142135623730951, 10000000000000000), 1);
    }

    #[test]
    fn compute_next_bits_matches_python_vectors() {
        fn synthetic_chain(n: u64, ts_step: u64, bits: i64) -> Vec<Value> {
            let mut blocks = Vec::new();
            let mut ts = TESTNET.genesis_time;
            for h in 0..n {
                blocks.push(json!({"height": h, "timestamp": ts, "target_bits": bits}));
                ts += ts_step;
            }
            blocks
        }
        let fast = synthetic_chain(20, 1, 12);
        assert_eq!(compute_next_bits(&TESTNET, &fast, 20), 11);
        let slow = synthetic_chain(20, 100, 12);
        assert_eq!(compute_next_bits(&TESTNET, &slow, 20), 13);
        let steady = synthetic_chain(20, 10, 12);
        assert_eq!(compute_next_bits(&TESTNET, &steady, 20), 12);
        assert_eq!(compute_next_bits(&TESTNET, &steady, 10), 12);
        assert_eq!(compute_next_bits(&TESTNET, &steady, 0), 12);
    }

    #[test]
    fn model_seed_for_height_matches_epoch_seed_of_genesis() {
        // Epoch 0 (heights 0..19): seed = sha256(genesis block hash).
        let c = new_chain();
        let genesis_hash = c.tip_hash().unwrap();
        let expected = hex::encode(Sha256::digest(hex::decode(&genesis_hash).unwrap()));
        assert_eq!(c.model_seed_for_height(1), expected);
        assert_eq!(c.model_seed_for_height(19), expected);
        // model_for_height(1) must derive a model whose forward pass
        // matches the Python model for the same seed (vectors.json
        // real-block-1 digest is checked in model.rs; here check the
        // seed -> model link only).
        let model = c.model_for_height(1).unwrap();
        let seed: [u8; 32] = hex::decode(&expected).unwrap().try_into().unwrap();
        assert_eq!(model, derive_model(&seed));
    }

    #[test]
    fn duplicate_coinbase_rejected_bip30_style() {
        // A block whose coinbase txid is already unspent is rejected,
        // even if everything else is valid. Build it by replaying the
        // genesis coinbase (message "The AI era has arrived.") as the
        // block-1 coinbase: same txid, same amount, but the reward at
        // height 1 is also 50 EPOCH, so only the BIP30 rule can catch
        // it -- mine it honestly so PoW passes, then check rejection.
        // (Mining here is a manual nonce search with the epoch model,
        // as the block's coinbase is fixed to the genesis coinbase.)
        let c = new_chain();
        let genesis_cb = c.blocks[0]["txs"][0].clone();
        let height = 1u64;
        let tpl = json!({
            "height": height,
            "prev_hash": c.tip_hash().unwrap(),
            "timestamp": TESTNET.genesis_time + 10,
            "target_bits": c.next_target_bits(Some(height)),
            "txs": [],
            "coinbase_value": 5_000_000_000u64,
        });
        // Mine a block whose coinbase is the genesis coinbase verbatim.
        let model = c.model_for_height(height).unwrap();
        // mine_block builds its own coinbase, so construct the block
        // manually: merkle root over [genesis_cb], then search the
        // nonce with the model directly.
        let root = merkle_root(&[compute_txid(&genesis_cb).unwrap()]);
        let mut nonce = 0u64;
        let block = loop {
            let ok = crate::model::check_pow(
                tpl["prev_hash"].as_str().unwrap(),
                &root,
                tpl["timestamp"].as_u64().unwrap(),
                nonce,
                tpl["target_bits"].as_i64().unwrap(),
                &model,
            );
            if ok {
                break json!({
                    "height": height,
                    "prev_hash": tpl["prev_hash"],
                    "timestamp": tpl["timestamp"],
                    "merkle_root": root,
                    "nonce": nonce,
                    "target_bits": tpl["target_bits"],
                    "txs": [genesis_cb],
                });
            }
            nonce += 1;
            assert!(nonce < 1_000_000, "PoW search did not converge");
        };
        let mut c = c;
        let (ok, err) = c.add_block(block);
        assert!(!ok, "duplicate coinbase must be rejected");
        assert!(
            err.unwrap().contains("duplicate coinbase"),
            "rejection reason must name the BIP30 rule"
        );
        assert_eq!(c.height(), 0, "tip unchanged after rejection");
    }

    // ---- headline replay: Python testnet chains, block for block ----
    //
    // Ground truth (recomputed from the chain files with the Python
    // reference implementation, which accepted every block):
    //   .testnet-m1:   9,207 blocks, miner ep1oqwgal5hhvvdsvctqbnhhcxxnci7jpor
    //                  balance 994,999,998,900 uEPOCH (9,949.999989 EPOCH),
    //                  tip ce1efdb03f58ccacd82813e221d62632a8cbf60afb31a6d4e1903b8753b92996
    //   .testnet-xnode: 2,529 blocks, wallet1 ep1vmupxyg4yi3x5ffmoufo7azrmmvvj4kp
    //                  balance 994,399,973,821 uEPOCH (9,943.99973821 EPOCH),
    //                  wallet2 ep1i3m4qomvkib35oacxs3z3j2c2zsiznho
    //                  balance 600,000,000 uEPOCH (6 EPOCH),
    //                  tip e80d7636d42ae4b6c76b250bc4c2a0a9183158d4d3d94235f319806128da7b1f
    // NOTE (2026-12-08): vectors.json `chain_replay` used to list
    // 9,949,999,989,000,000 / 9,943,999,738,210,000 for these two
    // balances -- 10,000x the replay-verified values (and 10,000x the
    // documented EPOCH balances in implementation.md). The generator
    // literals in gen_vectors.py and vectors.json were corrected to
    // the verified values above (Python-side replay re-confirmed
    // 2026-12-08). Also note gen_vectors.py regenerates its fixed
    // keypair randomly on every run, so do NOT regenerate
    // vectors.json wholesale to fix values -- edit literals directly.

    fn replay_file(path: &Path) -> (ChainState, usize) {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", path.display(), e));
        let mut chain = ChainState::new(TESTNET, None);
        let mut rejected = 0usize;
        let mut first_reject: Option<(u64, String)> = None;
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let block: Value = serde_json::from_str(line).unwrap();
            if i == 0 {
                // Genesis: already present in the fresh chain; check it
                // matches the file's genesis block exactly.
                assert_eq!(block_hash(&block).unwrap(), chain.tip_hash().unwrap());
                continue;
            }
            let height = block["height"].as_u64().unwrap_or(u64::MAX);
            let (ok, err) = chain.add_block(block);
            if !ok {
                rejected += 1;
                if first_reject.is_none() {
                    first_reject = Some((height, err.unwrap_or_default()));
                }
            }
        }
        assert_eq!(
            rejected, 0,
            "replay rejected {} block(s); first at height {:?}",
            rejected, first_reject
        );
        (chain, rejected)
    }

    fn workspace_epoch_dir() -> PathBuf {
        // Tests run with the workspace root as cwd in practice, but do
        // not rely on it: $HOME/workspace/epoch is the canonical home.
        let home = std::env::var("HOME").expect("HOME must be set");
        PathBuf::from(home).join("workspace").join("epoch")
    }

    #[test]
    fn replay_testnet_m1_matches_python_balances() {
        let path = workspace_epoch_dir()
            .join(".testnet-m1")
            .join("node")
            .join("blocks.jsonl");
        let (chain, _) = replay_file(&path);
        assert_eq!(chain.height(), 9206);
        assert_eq!(chain.blocks.len(), 9207);
        assert_eq!(
            chain.tip_hash().unwrap(),
            "ce1efdb03f58ccacd82813e221d62632a8cbf60afb31a6d4e1903b8753b92996"
        );
        assert_eq!(
            chain.get_balance("ep1oqwgal5hhvvdsvctqbnhhcxxnci7jpor"),
            994_999_998_900
        );
    }

    #[test]
    fn replay_testnet_xnode_matches_python_balances() {
        let path = workspace_epoch_dir()
            .join(".testnet-xnode")
            .join("nodeA")
            .join("blocks.jsonl");
        let (chain, _) = replay_file(&path);
        assert_eq!(chain.height(), 2528);
        assert_eq!(chain.blocks.len(), 2529);
        assert_eq!(
            chain.tip_hash().unwrap(),
            "e80d7636d42ae4b6c76b250bc4c2a0a9183158d4d3d94235f319806128da7b1f"
        );
        assert_eq!(
            chain.get_balance("ep1vmupxyg4yi3x5ffmoufo7azrmmvvj4kp"),
            994_399_973_821
        );
        assert_eq!(
            chain.get_balance("ep1i3m4qomvkib35oacxs3z3j2c2zsiznho"),
            600_000_000
        );
    }

    #[test]
    fn replay_testnet_m1_via_datadir_load() {
        // Same chain, loaded from disk through ChainState::new (the
        // blocks.jsonl reload path). Copy first: never write into the
        // recorded testnet datadir.
        let src = workspace_epoch_dir()
            .join(".testnet-m1")
            .join("node")
            .join("blocks.jsonl");
        let dir = std::env::temp_dir().join(format!("epoch-replay-m1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(&src, dir.join("blocks.jsonl")).unwrap();
        let chain = ChainState::new(TESTNET, Some(dir.clone()));
        assert_eq!(chain.height(), 9206);
        assert_eq!(
            chain.get_balance("ep1oqwgal5hhvvdsvctqbnhhcxxnci7jpor"),
            994_999_998_900
        );
        // The file must be byte-identical after a load (no rewrite on
        // load, no appends).
        let mut after = String::new();
        std::fs::File::open(dir.join("blocks.jsonl"))
            .unwrap()
            .read_to_string(&mut after)
            .unwrap();
        let before = std::fs::read_to_string(&src).unwrap();
        assert_eq!(after, before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
