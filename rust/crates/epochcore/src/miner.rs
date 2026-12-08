//! EPOCH miner — Rust port of `epochcore/miner.py`.
//!
//! Mining loop: take a block template, build the coinbase transaction,
//! compute the merkle root, iterate the nonce through the AI-model PoW
//! puzzle (see [`crate::model`]) until the digest is below target, then
//! return the block. [`mine_forever`] drives this against a node over
//! HTTP JSON-RPC (`getblocktemplate` / `submitblock`).
//!
//! CPU-only. The puzzle is one tiny quantized forward pass per nonce.
//!
//! Blocks and transactions are `serde_json::Value` (the same shape as
//! the Python dicts, and the same representation `crate::chain`,
//! `crate::net` and `crate::rpc` use). Canonical hashing / txid /
//! merkle root live in [`crate::types`]; this module defers to them and
//! never re-implements them (the Python wallet/miner duplicated them
//! locally; the Rust port must not).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::model::{derive_model, epoch_seed, puzzle_digest, Model};
use crate::types::{compute_txid, merkle_root};

/// Block reward, testnet: 50 EPOCH = 5_000_000_000 uEPOCH
/// (1 EPOCH = 10^8). Used only when the template carries no explicit
/// `coinbase_value`.
pub const COINBASE_REWARD_DEFAULT: u64 = 5_000_000_000;

/// Testnet difficulty window (implementation.md section 3). Used ONLY as
/// a fallback for the epoch number when a template carries no model
/// seed; the node MUST put the real seed in the template (see
/// [`model_for_template`]).
pub const TESTNET_DIFF_WINDOW: u64 = 20;

/// Coinbase tx (implementation.md sec. 4): inputs [], one output.
///
/// `amount` is the block reward + fees of the block's other txs, in
/// uEPOCH. No signature. `message` (coinbase only) is part of the txid
/// when present (see [`crate::types::compute_txid`]): miners pass
/// `message="height=<height>"` so coinbases paying the same address
/// the same amount in different blocks still have distinct txids.
pub fn build_coinbase(address: &str, amount: u64, message: Option<&str>) -> Value {
    let mut tx = json!({
        "inputs": [],
        "outputs": [{"address": address, "amount": amount}],
    });
    if let Some(m) = message {
        tx["message"] = Value::String(m.to_string());
    }
    tx
}

/// Integer target as a 33-byte big-endian value (2^256 needs 33 bytes):
/// a digest is valid iff `int(digest, 16) < 2 ** (256 - target_bits)`.
///
/// * `target_bits <= 0` -> 2^256 (every digest passes).
/// * `target_bits >= 256` -> 1 (only the all-zero digest passes).
/// * otherwise -> `1 << (256 - target_bits)`.
pub fn target_limit(target_bits: i64) -> [u8; 33] {
    let mut limit = [0u8; 33];
    if target_bits <= 0 {
        limit[0] = 1;
        return limit;
    }
    if target_bits >= 256 {
        limit[32] = 1;
        return limit;
    }
    let bit = 256 - target_bits; // 1..=255, counted from the LSB
    let byte_from_lsb = (bit / 8) as usize;
    let bit_in_byte = (bit % 8) as u8;
    limit[32 - byte_from_lsb] = 1u8 << bit_in_byte;
    limit
}

/// True iff the 64-hex-char `digest_hex` is numerically below `limit`
/// (a 33-byte big-endian integer from [`target_limit`]).
fn digest_below_limit(digest_hex: &str, limit: &[u8; 33]) -> bool {
    let digest = match hex::decode(digest_hex) {
        Ok(d) if d.len() == 32 => d,
        _ => return false,
    };
    if limit[0] != 0 {
        // limit is 2^256: every 256-bit digest is below it.
        return true;
    }
    digest.as_slice() < &limit[1..]
}

// --------------------------------------------------------------------------
// Mining
// --------------------------------------------------------------------------

/// Template field readers (the template is a JSON object, mirroring the
/// Python dict from `getblocktemplate`).
fn tpl_u64(template: &Value, field: &str) -> Option<u64> {
    template.get(field)?.as_u64()
}

fn tpl_i64(template: &Value, field: &str) -> Option<i64> {
    template.get(field)?.as_i64()
}

fn tpl_str<'a>(template: &'a Value, field: &str) -> Option<&'a str> {
    template.get(field)?.as_str()
}

/// Mine one block from `template`; return the block or `None`.
///
/// Template fields (as returned by the node's `getblocktemplate`):
/// `height` (int), `prev_hash` (64-hex), `timestamp` (int, unix),
/// `target_bits` (int), `txs` (list of non-coinbase txs, optional),
/// `coinbase_value` (int uEPOCH, optional; defaults to 50 EPOCH).
/// The coinbase pays `coinbase_value` to `address`. Its message is
/// `height=<height>` so its txid is unique per block (see
/// [`build_coinbase`] / [`crate::types::compute_txid`]).
/// Returns `None` if `stop` is set, the template is malformed, or the
/// 64-bit nonce space is exhausted. The returned block is exactly the
/// section-4 block object (header fields + `txs` with the coinbase
/// first) and passes [`crate::model::check_pow`].
pub fn mine_block(
    template: &Value,
    model: &Model,
    address: &str,
    stop: &AtomicBool,
) -> Option<Value> {
    mine_block_from(template, model, address, 0, 1, stop)
}

/// Strided form of [`mine_block`]: nonces are tried as
/// `start_nonce, start_nonce + nonce_step, ...` so parallel workers can
/// partition the space. Returns `None` if `stop` is set, the template
/// is malformed, the nonce space is exhausted, or `nonce_step` is 0
/// (which Python would loop on forever — refused here instead).
pub fn mine_block_from(
    template: &Value,
    model: &Model,
    address: &str,
    start_nonce: u64,
    nonce_step: u64,
    stop: &AtomicBool,
) -> Option<Value> {
    if nonce_step == 0 {
        return None;
    }
    let height = tpl_u64(template, "height")?;
    let prev_hash = tpl_str(template, "prev_hash")?.to_string();
    let timestamp = tpl_u64(template, "timestamp")?;
    let target_bits = tpl_i64(template, "target_bits")?;
    let coinbase_value = template
        .get("coinbase_value")
        .and_then(|v| v.as_u64())
        .or_else(|| template.get("reward").and_then(|v| v.as_u64()))
        .unwrap_or(COINBASE_REWARD_DEFAULT);
    let txs: Vec<Value> = template
        .get("txs")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let coinbase = build_coinbase(address, coinbase_value, Some(&format!("height={height}")));
    let mut all_txs = vec![coinbase];
    all_txs.extend(txs);
    let mut txids = Vec::with_capacity(all_txs.len());
    for tx in &all_txs {
        txids.push(compute_txid(tx).ok()?);
    }
    let root = merkle_root(&txids);
    let limit = target_limit(target_bits);

    let mut nonce = start_nonce;
    loop {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        let digest = puzzle_digest(&prev_hash, &root, timestamp, nonce, model);
        if digest_below_limit(&digest, &limit) {
            return Some(json!({
                "height": height,
                "prev_hash": prev_hash,
                "timestamp": timestamp,
                "merkle_root": root,
                "nonce": nonce,
                "target_bits": target_bits,
                "txs": all_txs,
            }));
        }
        // `checked_add` returning None covers nonce-space exhaustion
        // (mirrors Python's `while nonce <= _MAX_NONCE` bound).
        match nonce.checked_add(nonce_step) {
            Some(next) => nonce = next,
            None => return None,
        }
    }
}

/// Mine with `threads` workers partitioning the nonce space by stride.
///
/// Thread 0 tries nonces 0, N, 2N, ...; thread 1 tries 1, N+1, ... etc.
/// The first valid block found wins. `stop` aborts the search from the
/// outside (e.g. Ctrl-C in [`mine_forever`]).
pub fn mine_with_threads(
    template: &Value,
    model: &Model,
    address: &str,
    threads: usize,
    stop: &AtomicBool,
) -> Option<Value> {
    if threads <= 1 {
        return mine_block(template, model, address, stop);
    }
    let inner_stop = AtomicBool::new(false);
    let result: Mutex<Option<Value>> = Mutex::new(None);
    // Shared references (Copy) for the `move` closures below: moving the
    // Mutex / AtomicBool themselves would consume them on first use.
    let result_ref = &result;
    let inner_stop_ref = &inner_stop;
    thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for start in 0..threads as u64 {
            handles.push(s.spawn(move || {
                if let Some(block) = mine_block_from(
                    template,
                    model,
                    address,
                    start,
                    threads as u64,
                    inner_stop_ref,
                ) {
                    let mut guard = result_ref.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.is_none() {
                        *guard = Some(block);
                    }
                    inner_stop_ref.store(true, Ordering::Relaxed);
                }
            }));
        }
        // Poll for completion while propagating the outer stop flag.
        loop {
            if stop.load(Ordering::Relaxed) {
                inner_stop.store(true, Ordering::Relaxed);
            }
            if handles.iter().all(|h| h.is_finished()) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        for h in handles {
            let _ = h.join();
        }
    });
    result.into_inner().unwrap_or_else(|e| e.into_inner())
}

// --------------------------------------------------------------------------
// JSON-RPC driver (shared with wallet.rs — see crate::miner::rpc_call)
// --------------------------------------------------------------------------

/// One HTTP JSON-RPC 2.0 call. Returns the `result` value.
///
/// Returns `Err(String)` on transport failure, a JSON-RPC `error`
/// object, or a malformed response. Tolerant of a server that returns
/// the bare value instead of a `{"result": ...}` envelope (mirrors the
/// Python wallet's `_rpc_call`).
pub fn rpc_call(rpc_url: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let body = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    let resp = ureq::post(rpc_url)
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(10))
        .send_string(&body)
        .map_err(|e| match e {
            ureq::Error::Status(code, r) => format!(
                "RPC {method} failed: HTTP {code} from {rpc_url}: {}",
                r.into_string().unwrap_or_default()
            ),
            other => format!("RPC {method} failed: cannot reach {rpc_url}: {other}"),
        })?;
    let text = resp
        .into_string()
        .map_err(|e| format!("RPC {method} failed: bad response body: {e}"))?;
    let data: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("RPC {method} failed: bad JSON response: {e}"))?;
    if let Some(err) = data.get("error") {
        if !err.is_null() {
            return Err(format!("RPC {method} error: {err}"));
        }
    }
    if let Some(result) = data.get("result") {
        return Ok(result.clone());
    }
    Ok(data)
}

/// Derive the epoch model for a template.
///
/// Preferred: the template carries the model seed hex in `model_seed`
/// — the node knows the previous epoch's last block hash and must
/// supply it. Fallback (only correct for the first block of epoch 0,
/// where the tip hash IS the genesis hash): derive the seed from the
/// template's `prev_hash` via [`epoch_seed`]. The fallback is
/// deliberately loud about being a fallback.
pub fn model_for_template(template: &Value) -> Result<Model, String> {
    if let Some(seed_hex) = template.get("model_seed").and_then(|v| v.as_str()) {
        let seed = hex::decode(seed_hex)
            .map_err(|e| format!("bad model_seed hex in template: {e}"))?;
        return Ok(derive_model(&seed));
    }
    if let Some(seed_hex) = template.get("seed").and_then(|v| v.as_str()) {
        let seed = hex::decode(seed_hex)
            .map_err(|e| format!("bad seed hex in template: {e}"))?;
        return Ok(derive_model(&seed));
    }
    eprintln!(
        "[miner] WARNING: template has no model_seed; deriving seed \
         from prev_hash (correct only for the first block of epoch 0). \
         The node should supply model_seed in getblocktemplate."
    );
    let height = tpl_u64(template, "height")
        .ok_or_else(|| "template has no height".to_string())?;
    let prev_hash = tpl_str(template, "prev_hash")
        .ok_or_else(|| "template has no prev_hash".to_string())?;
    let epoch = height / TESTNET_DIFF_WINDOW;
    let prev = hex::decode(prev_hash)
        .map_err(|e| format!("bad prev_hash hex in template: {e}"))?;
    let prev32: [u8; 32] = prev
        .try_into()
        .map_err(|_| "prev_hash is not 32 bytes".to_string())?;
    Ok(derive_model(&epoch_seed(&prev32, epoch)))
}

/// Sleep `dur`, waking early if `stop` is set. Returns true if stopped.
fn sleep_or_stop(dur: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + dur;
    loop {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        thread::sleep(std::cmp::min(Duration::from_millis(100), deadline - now));
    }
}

/// Loop forever: getblocktemplate -> mine -> submitblock -> repeat.
///
/// Polls for a new template (new height/prev_hash); RPC failures are
/// retried after 5 s. Prints one line per mined/submitted block.
/// Returns when `stop` is set.
///
/// NOTE: Python's `mine_forever` has no stop parameter (it relies on
/// KeyboardInterrupt propagating). Rust has no such propagation, so the
/// stop flag is the equivalent: the CLI wires Ctrl-C to it.
pub fn mine_forever(rpc_url: &str, address: &str, threads: usize, stop: &AtomicBool) {
    println!("[miner] mining to {address} via {rpc_url} (threads={threads})");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let mut last_key: Option<(u64, String)> = None;
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let template = match rpc_call(rpc_url, "getblocktemplate", serde_json::json!([])) {
            Ok(v) => v,
            Err(e) => {
                println!("[miner] getblocktemplate failed: {e}; retry in 5s");
                let _ = std::io::Write::flush(&mut std::io::stdout());
                if sleep_or_stop(Duration::from_secs(5), stop) {
                    return;
                }
                continue;
            }
        };
        if !template.is_object() || template.get("prev_hash").is_none() {
            println!("[miner] bad template from node: {template}; retry in 5s");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if sleep_or_stop(Duration::from_secs(5), stop) {
                return;
            }
            continue;
        }
        let key = (
            template.get("height").and_then(|v| v.as_u64()).unwrap_or(0),
            template
                .get("prev_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        );
        if last_key.as_ref() == Some(&key) {
            if sleep_or_stop(Duration::from_secs(1), stop) {
                return;
            }
            continue;
        }
        last_key = Some(key);
        let model = match model_for_template(&template) {
            Ok(m) => m,
            Err(e) => {
                println!("[miner] cannot derive model: {e}; retry in 5s");
                let _ = std::io::Write::flush(&mut std::io::stdout());
                if sleep_or_stop(Duration::from_secs(5), stop) {
                    return;
                }
                continue;
            }
        };
        let t0 = Instant::now();
        let block = mine_with_threads(&template, &model, address, threads, stop);
        let Some(block) = block else {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            continue;
        };
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "[miner] mined height {} nonce {} in {:.2}s; submitting...",
            block["height"], block["nonce"], dt
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
        match rpc_call(rpc_url, "submitblock", serde_json::json!([block])) {
            Ok(result) => {
                println!("[miner] submitblock height {}: {}", block["height"], result);
            }
            Err(e) => {
                println!("[miner] submitblock failed: {e}");
            }
        }
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
}
