//! EPOCH wallet — keystore file, balance lookup, tx building/signing
//! (TESTNET ONLY). Rust port of `epochcore/wallet.py`.
//!
//! Keystore file: `<datadir>/wallet.json` (mode 0600), JSON fields:
//! `{"address": "ep1...", "pubkey_hex": "<hex>", "seckey_hex": "<hex>"}`
//!
//! WARNING: the keystore holds the private key in PLAINTEXT. It is a
//! testnet reference wallet only — protect the file (0600, local disk
//! only) and never copy it anywhere untrusted, never commit it, never
//! paste its contents. There is no encryption / passphrase in this
//! version by design (kept minimal for the testnet reference
//! implementation); that is a known limitation, not an oversight.
//!
//! Transaction format (implementation.md §4):
//! `{"inputs": [{"txid", "vout", "pubkey", "sig"}],
//!   "outputs": [{"address", "amount"}]}`
//! txid = sha256(canonical({"inputs": [{"txid", "vout"}...],
//!                          "outputs": [...]})) — WITHOUT pubkey/sig.
//! Each input's signature = ML-DSA sign of the raw txid bytes.
//! Fee = sum(inputs) - sum(outputs) >= 0. This wallet builds fee-0
//! transactions: any input surplus is returned to the sender as a change
//! output, so fee is exactly 0 unless the caller later edits the tx.
//!
//! Transactions are `serde_json::Value` (the same shape as the Python
//! dicts, and the same representation `crate::chain`, `crate::net` and
//! `crate::rpc` use). Canonical JSON / txid live in [`crate::types`];
//! this module reuses [`crate::types::compute_txid`] and never
//! re-implements it (the Python wallet duplicated it locally; the Rust
//! port must not).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::crypto::{
    address_from_pubkey, generate_keypair, keypair_from_hex, keypair_to_hex, sign,
};
use crate::miner::rpc_call;
use crate::types::compute_txid;

pub const WALLET_FILENAME: &str = "wallet.json";

/// uEPOCH per EPOCH.
pub const UEPOCH_PER_EPOCH: u64 = 100_000_000;

/// Default datadir: `~/.epoch` (Python: `Path.home() / ".epoch"`).
pub fn default_datadir() -> PathBuf {
    match std::env::var("HOME") {
        Ok(home) if !home.is_empty() => PathBuf::from(home).join(".epoch"),
        _ => PathBuf::from(".epoch"),
    }
}

fn keystore_path(datadir: &Path) -> PathBuf {
    datadir.join(WALLET_FILENAME)
}

// ---------------------------------------------------------------------------
// Address validation
// ---------------------------------------------------------------------------

/// True iff `address` has the EPOCH shape: 'ep1' + 32 lowercase base32
/// chars (35 total).
pub fn validate_address(address: &str) -> bool {
    address.len() == 35
        && address.starts_with("ep1")
        && address[3..]
            .chars()
            .all(|c| matches!(c, 'a'..='z' | '2'..='7'))
}

// ---------------------------------------------------------------------------
// Keystore file
// ---------------------------------------------------------------------------

/// A loaded wallet: address, keys, and where its keystore lives.
#[derive(Debug, Clone)]
pub struct Wallet {
    pub address: String,
    pub pubkey: Vec<u8>,
    pub seckey: Vec<u8>,
    pub pubkey_hex: String,
    pub seckey_hex: String,
    pub datadir: PathBuf,
}

/// On-disk keystore record (field order is alphabetical, matching
/// Python's `json.dump(..., sort_keys=True)` output).
#[derive(Debug, Serialize, Deserialize)]
struct KeystoreRecord {
    address: String,
    pubkey_hex: String,
    seckey_hex: String,
}

/// Create a new wallet in `datadir` and save its keystore (mode 0600).
///
/// Returns the wallet. Returns `Err` if a keystore already exists in
/// `datadir` — never silently overwrite an existing key, which would
/// destroy access to its funds.
pub fn new_wallet(datadir: &Path) -> Result<Wallet, String> {
    fs::create_dir_all(datadir)
        .map_err(|e| format!("cannot create datadir {}: {e}", datadir.display()))?;
    let path = keystore_path(datadir);
    if path.exists() {
        return Err(format!("wallet already exists: {}", path.display()));
    }

    let (pubkey, seckey) = generate_keypair();
    let (pubkey_hex, seckey_hex) = keypair_to_hex(&pubkey, &seckey)?;
    let address = address_from_pubkey(&pubkey)?;
    let record = KeystoreRecord {
        address: address.clone(),
        pubkey_hex: pubkey_hex.clone(),
        seckey_hex: seckey_hex.clone(),
    };
    // O_EXCL + 0o600: fail if the file appears between the check and the
    // write, and never create it world-readable even briefly.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("wallet already exists: {}", path.display())
            } else {
                format!("cannot create keystore {}: {e}", path.display())
            }
        })?;
    let text = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?;
    if let Err(e) = file.write_all(text.as_bytes()).and_then(|()| file.write_all(b"\n")) {
        let _ = fs::remove_file(&path);
        return Err(format!("cannot write keystore {}: {e}", path.display()));
    }
    drop(file);
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(Wallet {
        address,
        pubkey,
        seckey,
        pubkey_hex,
        seckey_hex,
        datadir: datadir.to_path_buf(),
    })
}

/// Load the keystore from `datadir`.
///
/// Returns `Err` if there is no keystore, if the file is malformed, or
/// if the stored address does not match the stored pubkey (tampered
/// file). Best-effort tightens the file mode to 0600 on load.
pub fn load_wallet(datadir: &Path) -> Result<Wallet, String> {
    let path = keystore_path(datadir);
    if !path.exists() {
        return Err(format!(
            "no wallet in {} — run `epoch-wallet new` first",
            datadir.display()
        ));
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("corrupt keystore {}: {e}", path.display()))?;
    let record: KeystoreRecord = serde_json::from_str(&text)
        .map_err(|e| format!("corrupt keystore {}: {e}", path.display()))?;
    let (pubkey, seckey) = keypair_from_hex(&record.pubkey_hex, &record.seckey_hex)
        .map_err(|e| format!("corrupt keystore {}: {e}", path.display()))?;
    if !validate_address(&record.address) {
        return Err(format!(
            "corrupt keystore {}: bad address {:?}",
            path.display(),
            record.address
        ));
    }
    if address_from_pubkey(&pubkey)? != record.address {
        return Err(format!(
            "corrupt keystore {}: address does not match pubkey",
            path.display()
        ));
    }
    if let Ok(md) = fs::metadata(&path) {
        if md.permissions().mode() & 0o777 != 0o600 {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(Wallet {
        address: record.address,
        pubkey,
        seckey,
        pubkey_hex: record.pubkey_hex,
        seckey_hex: record.seckey_hex,
        datadir: datadir.to_path_buf(),
    })
}

// ---------------------------------------------------------------------------
// RPC: balance / UTXOs
// ---------------------------------------------------------------------------

fn as_u64(value: &serde_json::Value, what: &str) -> Result<u64, String> {
    value
        .as_u64()
        .ok_or_else(|| format!("RPC returned non-integer {what}: {value}"))
}

/// Balance of `address` in uEPOCH (via RPC `getbalance`).
pub fn get_balance(rpc_url: &str, address: &str) -> Result<u64, String> {
    if !validate_address(address) {
        return Err(format!("invalid EPOCH address: {address:?}"));
    }
    let result = rpc_call(rpc_url, "getbalance", serde_json::json!([address]))?;
    if let Some(obj) = result.as_object() {
        for key in ["balance", "amount", "total"] {
            if let Some(v) = obj.get(key) {
                return as_u64(v, "balance");
            }
        }
        return Err(format!("RPC getbalance returned unknown dict: {result}"));
    }
    as_u64(&result, "balance")
}

/// One unspent output (via RPC `listunspent`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub txid: String,
    pub vout: u64,
    pub amount: u64,
    pub address: String,
}

/// UTXOs of `address` (via RPC `listunspent`).
///
/// Returns `[{"txid", "vout", "amount" (uEPOCH), "address"}, ...]`.
/// Returns `Err` if the node does not implement `listunspent`.
pub fn list_unspent(rpc_url: &str, address: &str) -> Result<Vec<Utxo>, String> {
    if !validate_address(address) {
        return Err(format!("invalid EPOCH address: {address:?}"));
    }
    let result = rpc_call(rpc_url, "listunspent", serde_json::json!([address]))?;
    let list = result
        .as_array()
        .ok_or_else(|| format!("RPC listunspent returned non-list: {result}"))?;
    let mut utxos = Vec::with_capacity(list.len());
    for entry in list {
        let obj = entry
            .as_object()
            .ok_or_else(|| format!("RPC listunspent bad entry: {entry}"))?;
        let txid = obj.get("txid").and_then(|v| v.as_str());
        let vout = obj.get("vout").and_then(|v| v.as_u64());
        let amount = obj.get("amount").and_then(|v| v.as_u64());
        let (Some(txid), Some(vout), Some(amount)) = (txid, vout, amount) else {
            return Err(format!("RPC listunspent bad entry: {entry}"));
        };
        if txid.len() != 64 {
            return Err(format!("RPC listunspent bad entry: {entry}"));
        }
        utxos.push(Utxo {
            txid: txid.to_string(),
            vout,
            amount,
            address: obj
                .get("address")
                .and_then(|v| v.as_str())
                .unwrap_or(address)
                .to_string(),
        });
    }
    Ok(utxos)
}

// ---------------------------------------------------------------------------
// Transaction building / sending
// ---------------------------------------------------------------------------

/// Build and sign a transaction spending `amount_u` to `to_addr`.
///
/// Fetches UTXOs via `listunspent`, selects largest-first (skipping
/// zero-value UTXOs, which can never contribute) until the amount is
/// covered, returns any surplus to `from_addr` as a change output
/// (fee is therefore exactly 0), computes the txid over the unsigned
/// skeleton (implementation.md §4), and signs each input over the raw
/// txid bytes with `seckey`.
///
/// Returns `Err` on a bad amount / address / key mismatch, and on
/// insufficient funds (message states the available total).
pub fn build_tx(
    rpc_url: &str,
    from_addr: &str,
    to_addr: &str,
    amount_u: u64,
    seckey: &[u8],
    pubkey: &[u8],
) -> Result<Value, String> {
    if amount_u == 0 {
        return Err("amount_uEPOCH must be positive".to_string());
    }
    if !validate_address(from_addr) {
        return Err(format!("invalid sender address: {from_addr:?}"));
    }
    if !validate_address(to_addr) {
        return Err(format!("invalid recipient address: {to_addr:?}"));
    }
    if address_from_pubkey(pubkey)? != from_addr {
        return Err("pubkey does not match from_addr — refusing to sign".to_string());
    }

    let utxos = list_unspent(rpc_url, from_addr)?;
    // Zero-value UTXOs can never contribute (and after the reward hits 0
    // the chain accumulates thousands of them); skip them entirely.
    // Largest-first: pick the fewest inputs that cover the amount, so a
    // spend stays small even on a chain littered with dust. Tie-break by
    // (txid, vout) for determinism.
    let mut candidates: Vec<&Utxo> = utxos.iter().filter(|u| u.amount > 0).collect();
    candidates.sort_by(|a, b| {
        b.amount
            .cmp(&a.amount)
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| a.vout.cmp(&b.vout))
    });
    let mut selected: Vec<&Utxo> = Vec::new();
    let mut total: u64 = 0;
    for utxo in candidates {
        selected.push(utxo);
        total = total.saturating_add(utxo.amount);
        if total >= amount_u {
            break;
        }
    }
    if total < amount_u {
        return Err(format!(
            "insufficient funds: need {amount_u} uEPOCH, have {total} uEPOCH in {} UTXO(s)",
            utxos.len()
        ));
    }

    let mut outputs = vec![json!({"address": to_addr, "amount": amount_u})];
    let change = total - amount_u;
    if change > 0 {
        outputs.push(json!({"address": from_addr, "amount": change}));
    }

    let mut tx = json!({
        "inputs": selected.iter().map(|u| json!({
            "txid": u.txid,
            "vout": u.vout,
            "pubkey": hex::encode(pubkey),
            "sig": "",
        })).collect::<Vec<_>>(),
        "outputs": outputs,
    });
    let txid = compute_txid(&tx)?;
    let txid_bytes =
        hex::decode(&txid).map_err(|e| format!("computed txid is not hex: {e}"))?;
    for inp in tx["inputs"].as_array_mut().expect("inputs is an array") {
        let sig = sign(seckey, &txid_bytes).map_err(|e| format!("signing failed: {e}"))?;
        inp["sig"] = Value::String(hex::encode(sig));
    }
    Ok(tx)
}

/// Submit a signed tx via RPC `sendrawtransaction`; returns the result.
///
/// The node is expected to return the txid string. Returns `Err` on a
/// malformed tx, RPC failure / node rejection.
pub fn send_tx(rpc_url: &str, tx: &Value) -> Result<serde_json::Value, String> {
    if !tx.is_object()
        || tx.get("inputs").and_then(|v| v.as_array()).map(|a| a.is_empty()).unwrap_or(true)
        || tx.get("outputs").and_then(|v| v.as_array()).map(|a| a.is_empty()).unwrap_or(true)
    {
        return Err("tx must have non-empty inputs and outputs".to_string());
    }
    rpc_call(rpc_url, "sendrawtransaction", serde_json::json!([tx]))
}
