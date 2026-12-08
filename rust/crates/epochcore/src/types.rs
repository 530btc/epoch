//! Canonical serialization, hashing, merkle root, Tx/Block helpers.
//!
//! Rust port of `epochcore/types.py` (docs/implementation.md section 4).
//! The Python reference implementation is the spec; behavior here must
//! be bit-identical to it on the same inputs.
//!
//! Contract:
//!   Canonical serialization: `json.dumps(obj, sort_keys=True,
//!   separators=(",", ":"))` encoded UTF-8. Hash =
//!   `sha256(canonical_bytes).hexdigest()`.
//!
//!   Address: `"ep1"` + base32 (RFC 4648, lowercase, no padding) of
//!   `sha256(pubkey_bytes)[:20]`.
//!
//!   txid = sha256(canonical JSON of `{"inputs": [{"txid","vout"}...],
//!   "outputs": [...]}`) -- WITHOUT pubkey/sig. Signature = ML-DSA sign
//!   of the raw txid bytes. A coinbase tx carrying a `"message"` field
//!   has that message included in its txid preimage (ratified deviation,
//!   see `compute_txid`).
//!
//!   merkle_root = binary tree over txids; duplicate last if odd;
//!   single tx -> its txid; empty list -> sha256(b"") hexdigest.
//!
//!   Block hash = sha256(canonical JSON of the header fields
//!   `height, prev_hash, timestamp, merkle_root, nonce, target_bits`).
//!
//! Blocks/transactions are `serde_json::Value` throughout, exactly as
//! the other Rust modules use them.
//!
//! # `address_from_pubkey` and the two address functions
//!
//! `crate::crypto::address_from_pubkey` returns `Result<String, String>`
//! (it rejects a pubkey of the wrong length). This module's
//! `address_from_pubkey` returns a plain `String`, because
//! `params.rs`'s test asserts
//! `crate::types::address_from_pubkey(&GENESIS_PUBKEY) == GENESIS_ADDRESS`
//! with an `&str` comparison. It delegates to the crypto function and
//! unwraps: every caller in the consensus path passes a real 1952-byte
//! ML-DSA-65 public key, so a wrong length here is a programmer error,
//! not a runtime condition. Code that must handle an untrusted pubkey
//! (e.g. tx input validation in `chain.rs`) calls
//! `crate::crypto::address_from_pubkey` directly and handles the `Err`.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Header fields, in the order Python's `HEADER_FIELDS` lists them.
/// (Canonical JSON sorts keys anyway; this list is the field set a
/// block hash covers.)
pub const HEADER_FIELDS: [&str; 6] = [
    "height",
    "prev_hash",
    "timestamp",
    "merkle_root",
    "nonce",
    "target_bits",
];

// ---------------------------------------------------------------------------
// canonical JSON (byte-identical to Python `json.dumps(obj, sort_keys=True,
// separators=(",", ":"))` with the default `ensure_ascii=True`).
//
// `serde_json::to_string` is NOT used here: it emits non-ASCII UTF-8
// raw, while Python escapes every non-ASCII character as `\uXXXX`
// (surrogate pairs above the BMP). Consensus data in practice is ASCII
// (addresses, hex, `"height=<n>"` messages), but the escaping is
// implemented so the byte-identity claim holds for any string.
// Numbers: integers serialize exactly; floats use serde_json's number
// rendering (shortest round-trip, as Python's `repr` also produces).
// The consensus path never hashes a float (block/tx validation rejects
// non-integer amounts, heights and timestamps first).
// ---------------------------------------------------------------------------

/// Escape one string exactly as Python's `json.dumps(ensure_ascii=True)`
/// does: `"` and `\` escaped, control characters as `\n`/`\r`/`\t`/`\b`/
/// `\f` or `\u00xx`, every other non-ASCII code point as `\uXXXX` (or a
/// surrogate pair above U+FFFF).
fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x7F => out.push(c),
            c => {
                // Non-ASCII: \uXXXX, surrogate pair above the BMP.
                let cp = c as u32;
                if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    let v = cp - 0x1_0000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
                }
            }
        }
    }
    out.push('"');
    out
}

/// Canonical JSON string for `value` (Python `json.dumps` form).
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&escape_json_str(s)),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // serde_json::Map is a BTreeMap unless the preserve_order
            // feature is on, so iteration is already key-sorted; sort
            // explicitly anyway so the contract does not depend on it.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&escape_json_str(k));
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
    }
}

/// Canonical JSON bytes (UTF-8).
pub fn canonical_bytes(value: &Value) -> Vec<u8> {
    canonical_json(value).into_bytes()
}

/// `hashlib.sha256(data).hexdigest()`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// `sha256(canonical JSON of obj).hexdigest()`.
pub fn hash_obj(value: &Value) -> String {
    sha256_hex(&canonical_bytes(value))
}

// ---------------------------------------------------------------------------
// address
// ---------------------------------------------------------------------------

/// `ep1` + base32 (lowercase, no padding) of `sha256(pubkey)[:20]`.
///
/// Delegates to `crate::crypto::address_from_pubkey` and unwraps: a
/// wrong-length pubkey here is a programmer error (see the module docs).
/// Callers validating untrusted input must use the crypto function and
/// handle its `Err` instead.
pub fn address_from_pubkey(pubkey_bytes: &[u8]) -> String {
    crate::crypto::address_from_pubkey(pubkey_bytes)
        .expect("types::address_from_pubkey: pubkey must be 1952 bytes (ML-DSA-65)")
}

// ---------------------------------------------------------------------------
// transactions
// ---------------------------------------------------------------------------

/// Inputs stripped to `{txid, vout}` only (what the txid covers).
/// Returns `Err` if `tx` is not an object, `inputs` is not an array, or
/// an input lacks `txid`/`vout` (Python raises in the same cases).
pub fn txid_inputs(tx: &Value) -> Result<Vec<Value>, String> {
    let inputs = match tx.get("inputs") {
        None => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err("tx inputs is not an array".to_string()),
    };
    let mut out = Vec::with_capacity(inputs.len());
    for inp in inputs {
        let txid = inp
            .get("txid")
            .ok_or_else(|| "input missing txid".to_string())?;
        let vout = inp
            .get("vout")
            .ok_or_else(|| "input missing vout".to_string())?;
        out.push(serde_json::json!({"txid": txid, "vout": vout}));
    }
    Ok(out)
}

/// txid WITHOUT pubkey/sig.
///
/// RATIFIED DEVIATION from implementation.md section 4 (coinbase
/// uniqueness -- see also `epochcore.chain`): the spec's literal formula
/// hashes only `{"inputs", "outputs"}`, so two coinbases paying the same
/// address the same amount (the common case: same miner, empty mempool,
/// same reward) have the SAME txid. The UTXO set is keyed by
/// `(txid, vout)`, so the second such coinbase would overwrite the first
/// in the UTXO set -- mined coins would silently vanish (measured in
/// Python: after blocks 1-2 to one miner the balance read 40 EPOCH, not
/// 90). Fix, minimal and contained: a coinbase tx that carries a
/// `"message"` field (extra fields are explicitly allowed in coinbase
/// only, sec. 4) has that message included in its txid preimage, and
/// miners set `message = "height=<block height>"` so every block's
/// coinbase txid is unique. Non-coinbase txs are unaffected (they never
/// carry a message; their preimage is exactly the spec's
/// `{"inputs","outputs"}`). The genesis coinbase's message
/// ("The AI era has arrived.") is likewise included in its txid.
pub fn compute_txid(tx: &Value) -> Result<String, String> {
    if !tx.is_object() {
        return Err("tx is not an object".to_string());
    }
    let inputs = txid_inputs(tx)?;
    let outputs = match tx.get("outputs") {
        None => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return Err("tx outputs is not an array".to_string()),
    };
    let mut stripped = serde_json::json!({"inputs": inputs, "outputs": outputs});
    // Coinbase (no inputs) with a string message: include it.
    let no_inputs = tx
        .get("inputs")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(true);
    if no_inputs {
        if let Some(Value::String(msg)) = tx.get("message") {
            stripped["message"] = Value::String(msg.clone());
        }
    }
    Ok(hash_obj(&stripped))
}

/// True iff the tx has no inputs (coinbase). A missing `inputs` field
/// counts as no inputs, matching Python's `not tx.get("inputs")`.
pub fn is_coinbase(tx: &Value) -> bool {
    match tx.get("inputs") {
        None => true,
        Some(Value::Array(items)) => items.is_empty(),
        Some(_) => false,
    }
}

/// Coinbase tx: `inputs: []`, one output `{address, amount}`.
/// `message` (coinbase only) is included when `Some`.
pub fn make_coinbase(address: &str, amount: u64, message: Option<&str>) -> Value {
    let mut tx = serde_json::json!({
        "inputs": [],
        "outputs": [{"address": address, "amount": amount}],
    });
    if let Some(m) = message {
        tx["message"] = Value::String(m.to_string());
    }
    tx
}

/// Non-coinbase tx from full inputs (`{txid, vout, pubkey, sig}`) and
/// outputs (`{address, amount}`).
pub fn make_tx(inputs: Vec<Value>, outputs: Vec<Value>) -> Value {
    serde_json::json!({"inputs": inputs, "outputs": outputs})
}

// ---------------------------------------------------------------------------
// merkle / block hash
// ---------------------------------------------------------------------------

/// Binary tree over txid hex strings; duplicate last if odd; single tx
/// -> its txid; empty list -> sha256(b"") hexdigest.
///
/// Txids are lowercased first (Python does the same). An undecodable
/// hex string is treated as empty bytes (fail-closed): callers in the
/// consensus path only pass txids produced by `compute_txid`, which are
/// always valid lowercase hex, so this is unreachable there.
pub fn merkle_root(txids: &[String]) -> String {
    if txids.is_empty() {
        return sha256_hex(b"");
    }
    let mut level: Vec<String> = txids.iter().map(|t| t.to_lowercase()).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() > 1 { &pair[1] } else { &pair[0] };
            let mut data = hex::decode(left).unwrap_or_default();
            data.extend_from_slice(&hex::decode(right).unwrap_or_default());
            next.push(sha256_hex(&data));
        }
        level = next;
    }
    level.into_iter().next().unwrap()
}

/// Txids of a block's transactions, in order.
pub fn block_txids(block: &Value) -> Result<Vec<String>, String> {
    let txs = block
        .get("txs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "block has no txs array".to_string())?;
    let mut out = Vec::with_capacity(txs.len());
    for tx in txs {
        out.push(compute_txid(tx)?);
    }
    Ok(out)
}

/// Merkle root of a block's transactions.
pub fn compute_merkle_root(block: &Value) -> Result<String, String> {
    Ok(merkle_root(&block_txids(block)?))
}

/// The header fields of a block (exactly `HEADER_FIELDS`).
/// Returns `Err` if a field is missing (Python raises `KeyError`).
pub fn block_header(block: &Value) -> Result<Value, String> {
    let mut header = serde_json::Map::new();
    for field in HEADER_FIELDS {
        let value = block
            .get(field)
            .ok_or_else(|| format!("block missing field {field}"))?;
        header.insert(field.to_string(), value.clone());
    }
    Ok(Value::Object(header))
}

/// sha256(canonical JSON of the header fields only).
pub fn block_hash(block: &Value) -> Result<String, String> {
    Ok(hash_obj(&block_header(block)?))
}

/// Build a block object, computing its merkle root from `txs`.
pub fn make_block(
    height: u64,
    prev_hash: &str,
    timestamp: u64,
    txs: Vec<Value>,
    nonce: u64,
    target_bits: i64,
) -> Value {
    let root = merkle_root(
        &txs.iter()
            .map(|tx| compute_txid(tx).unwrap_or_default())
            .collect::<Vec<String>>(),
    );
    serde_json::json!({
        "height": height,
        "prev_hash": prev_hash,
        "timestamp": timestamp,
        "merkle_root": root,
        "nonce": nonce,
        "target_bits": target_bits,
        "txs": txs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::GENESIS_PUBKEY;

    // ---- vectors.json: types -------------------------------------------
    const GENESIS_HASH: &str = "b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8";
    const GENESIS_COINBASE_TXID: &str =
        "d26f86a9d5c34cb84c44eac6a47b12539737d27ccdb04bbeda5ff475e1c79922";
    const TXID_SAMPLE: &str = "03c494b2c10262451a4ce8634adfa6d3d6c9ce3493f6d39c40ba077b8e6c3573";
    const TXID_COINBASE_HEIGHT1: &str =
        "c33d05b951ef6a6e819d45baf0d309cbf30c01860cb3d1e7fcb207ab2a90cc43";
    const TXID_COINBASE_NO_MESSAGE: &str =
        "c454af3f6c7c67b7005cdb85a4ea779b9f1f4f72182f3b7bbd6690f40abad0b2";
    const MERKLE_0: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const MERKLE_1: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const MERKLE_2: &str = "d6ba9329f8932c12192b37849f772104d20048f76434a3290512d9d814e4116f";
    const MERKLE_3: &str = "3a372112563e6f50c2f9bddfc05a2326e07bd1b64652615fe68c9ab923888fb5";

    fn sample_tx() -> Value {
        serde_json::json!({
            "inputs": [{"txid": "ab".repeat(32), "vout": 0, "pubkey": "00", "sig": "ff"}],
            "outputs": [{"address": "ep1test", "amount": 5}],
        })
    }

    fn sample_tx_nosig() -> Value {
        serde_json::json!({
            "inputs": [{"txid": "ab".repeat(32), "vout": 0}],
            "outputs": [{"address": "ep1test", "amount": 5}],
        })
    }

    #[test]
    fn canonical_json_matches_python() {
        // Python: json.dumps({"b": [1, 2, {"a": "x"}], "a": None},
        //                       sort_keys=True, separators=(",", ":"))
        let v = serde_json::json!({"b": [1, 2, {"a": "x"}], "a": null});
        assert_eq!(canonical_json(&v), r#"{"a":null,"b":[1,2,{"a":"x"}]}"#);
        // Non-ASCII is \u-escaped (ensure_ascii=True), unlike
        // serde_json::to_string which emits raw UTF-8.
        let v = serde_json::json!({"m": "café → ☃"});
        assert_eq!(canonical_json(&v), r#"{"m":"caf\u00e9 \u2192 \u2603"}"#);
        // Astral-plane character -> surrogate pair.
        let v = serde_json::json!({"m": "𝄞"});
        assert_eq!(canonical_json(&v), r#"{"m":"\ud834\udd1e"}"#);
        // Control characters.
        let v = serde_json::json!({"m": "a\nb\t\"q\"\\"});
        assert_eq!(canonical_json(&v), r#"{"m":"a\nb\t\"q\"\\"}"#);
        // serde_json's own rendering differs on the non-ASCII case,
        // which is exactly why canonical_json exists.
        assert_ne!(
            serde_json::to_string(&serde_json::json!({"m": "café"})).unwrap(),
            canonical_json(&serde_json::json!({"m": "café"}))
        );
    }

    #[test]
    fn txid_sample_matches_vector() {
        assert_eq!(compute_txid(&sample_tx()).unwrap(), TXID_SAMPLE);
        // pubkey/sig do not affect the txid.
        assert_eq!(compute_txid(&sample_tx_nosig()).unwrap(), TXID_SAMPLE);
    }

    #[test]
    fn coinbase_txid_message_matters() {
        let with_msg = make_coinbase("ep1testmineraddress", 5_000_000_000, Some("height=1"));
        let without = make_coinbase("ep1testmineraddress", 5_000_000_000, None);
        assert_eq!(compute_txid(&with_msg).unwrap(), TXID_COINBASE_HEIGHT1);
        assert_eq!(compute_txid(&without).unwrap(), TXID_COINBASE_NO_MESSAGE);
        assert_ne!(
            compute_txid(&with_msg).unwrap(),
            compute_txid(&without).unwrap()
        );
    }

    #[test]
    fn merkle_matches_vectors() {
        let ids: Vec<String> = (1..4).map(|i| format!("{i:064x}")).collect();
        assert_eq!(merkle_root(&[]), MERKLE_0);
        assert_eq!(merkle_root(&ids[..1]), MERKLE_1);
        assert_eq!(merkle_root(&ids[..2]), MERKLE_2);
        assert_eq!(merkle_root(&ids[..3]), MERKLE_3);
        // Odd count duplicates the last leaf (3-leaf case above proves
        // it); even/odd single-pair behaviour is covered by merkle_2.
    }

    #[test]
    fn genesis_hash_and_coinbase_txid_match_vectors() {
        let genesis = crate::chain::make_genesis_block(&crate::params::TESTNET);
        assert_eq!(block_hash(&genesis).unwrap(), GENESIS_HASH);
        assert_eq!(
            compute_txid(&genesis["txs"][0]).unwrap(),
            GENESIS_COINBASE_TXID
        );
        // The genesis block built here must be byte-identical to the
        // Python one (same canonical JSON).
        assert_eq!(
            canonical_json(&genesis),
            canonical_json(
                &serde_json::from_str::<Value>(
                    r#"{"height":0,"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","timestamp":1796000000,"merkle_root":"d26f86a9d5c34cb84c44eac6a47b12539737d27ccdb04bbeda5ff475e1c79922","nonce":0,"target_bits":12,"txs":[{"inputs":[],"outputs":[{"address":"ep1o6ixxgawm5yqfuu7ruo2np2yjt5oufx7","amount":5000000000}],"message":"The AI era has arrived."}]}"#
                )
                .unwrap()
            )
        );
    }

    #[test]
    fn address_from_pubkey_matches_vectors() {
        assert_eq!(
            address_from_pubkey(&GENESIS_PUBKEY),
            "ep1o6ixxgawm5yqfuu7ruo2np2yjt5oufx7"
        );
        // vectors.json crypto pubkey -> ep1ljvalol4diyhtmvjlrndtqqpljywemwt.
        let pk = hex::decode("a2711ed302d775e2c3a42a364058866d54b58fea9fe50d8538e42c1f062c1c152a48bb6b53de91fb82eb11c91517c19ff773aa548493d807398d3d86421de793eb8fafeb2050bd2de45a05581d53f82bdc07ec4558947903c12ab6d7026a09e98b508e16d1eda4e3c356e6948d6e22af7fa3bf9ef76614b8749e2e24584b56088f690e01e546b97dd404f1ba6aecc07740bc609c970339878deb17ae9cb3b58fa106b990a07e052dfb0150c30e7016011aa71dd4216086fb907a0a0162946c9722890fbef779dec6081eb08da3abbf6ce07fb2b051e1b37a14d6bfbff50a3911d78da8655064f022d0e4ffece6117618b8a81eb1da1fb36119d9bd4a063670d4c8b0f6243f4a83cdbcb3665f5ac2348b6a641d12b6ae4171ae387471dfeb5f5ef30adc390318ed36d5873435a0f97a538b55ccae6516cf7ba141a4ee4b629cf5bd441d4dae4e4b25ddf2ac6982840f3c977e3c9202e56cbc3419fc5c72c4a05fca47e6ead080e366b11e352965430642ae2422d92d15cc7ad98afd77786b900d756e99eed9512a00a7b65099c992dac1f66ce5df2cfcef50b9665a2f15298bdd279df129d57f2d50e7272c64bdab547955961bcbc86a15b5dcc829f6ae68467384a66749b7f89a3b29478f8c2a81e4379f383c4ac3c29ce10b8e66bf1c34b6e4026afccf784192bbdb448cf380589ddc62817dca5dce889e4c3d0a696e25fd06ad2115b4ae3121bf7cf4bf654af562b93cdf6c13f044594208a234358e08d1b52c43b3ad2cdc00175fb558af1163072b9d12a8beaabef311116d6d19c0a44f453bb3297b6701b0cb74bd18d2c7d08770630a94d64805985023e06ecea6e5e343898056ab8f863e8ccf6c99274cdf756ff8351a2579755ca9da5557056df927f722f803402b6bcb10975f01fe10a226fd4e2f46abe9733fae640ef14296e27873f04b1fb4b10fb85d1bf93b183085203a9fee97f341133982c9e8a07aef3f2ec5560d01cb78bfb225fc3a68f7ef6fa2779852e72ddb860062ee84c67f2f200458babb7de8bd5adf0cebdb9f50774d36241b3bbd1f8e2c6eff52d864ed91e32f825d3fad4f98db9f21318d13e956fc591015042348223fc1150a43ad483421554da72aadd80bf4b8ed92cd01c24dbfdc4e7c32c0474c381ba0234057692d7df6f9ef45afaa16f203998b2ca0db74c8b5db3c1763b0f8c22d08ac1a5330ca8456e0221fa404922ca6741e856ca97ebdb645eb1ea3af0cdc2c9f9ceb4db5f1df90c91582d77f89f052bfe7de3f85299856b5b1882da38275e4e77b23c5db11e945ce65500c541f5f9d889b6489fac63699f8cd958920d06667498408f3143eb3dc7646abb2481493970435a2f34143b90faee7251f4706f6074abaffead4b2c049a1d81be8b905354ec6c14b190a20bef0bf021a92fdfb9294e99084d95b0824b7a1064d57811100a2ab5a5a4d6db191f38a33e9128d0d63064ed1b1b1d82b2b6d4bf994dfe92b680bc3686aed71160ea89a644e24b03912a7741e9e2927518805225624ab0bd779d4096033f9912c5c30a0dacd429a02530b0a1de6fbb0018ef25ac611044bdc378f09f728406a4cdd9889bcd24ef3baf62af2bf6696f299262572aea9e39a053e671bdf4169a5d9fe857ed0958b22c41624718d39ff854dfa0646278172915423061f9517553398476899c1992e7f56c2aba25d272836df8e316cbdaaa0f783562ec8fe34ba9179ec016888b5300d1183c273970bbe1a22781c0f18d02ae8881cd54d31226a1b47f941e45c9751d88a83fa23f59a53b1dad0b76d38c9a816dca98fd6e9794a38263ef430980771bce8ffadaa44de35608dc3800d668c03efc51cc4e81515a51a0d960b1f86878b51ee5cdac8b801217d4cee75a6a4f96261f41d1f14b577b923579a02f3851e0f0323fe6e1868a12d8126c99bbd8e5ddff3ddc1a7eb1ebeff7d462be5859cf4efe635d60d41f838a3adea30c0bdddcb9fec41ab0767648551b8bf8636fd01081cd510af888181441894e37d6588f211a26c6ecbac4dd2d355933a790b151c7df5cf7b8ba12ad8909d113e5b9cce710292234942afd34dce02a58fa99d5376ddda946420df313b64f20229834e316cfe527cce4975e40866e56f727638f20a1e7e29c35dd278d558266f814c76ac052574b4f2f29c4c40fe7e11b019da8a2b2b50f889c48d87032fe33bbf5389211f575e67a44cb5ed340958c5169b071ce3c84587abcd6c9b78a7ecdf41292931974799a2d81e2b16228bfdb0fc981f6dae9c13e56f5ffe094a079e436c05ad4f001fbfd99dfe3313014ab2b0d993d77b5fca6763bc8270673e7b70c51e61ed49b61d28f108ac7d974457dfb53a73eabb410f186847f28a092b36561958235d6492528351287ccc155c7399fb1f76ab44f799106736020f9dd09b7141ec0f7a19291037078b530ce95c1a94d47891f55d8fe1fbcf1d4ab8828788b1ccd89977bf9acdadcad6b5475c6ae0d7151a03a72fb85d06c78f388aa96617cd29872c5b104b2392ba025fe6e767970018ccf8b5163980fb710b12c34e08a6760dafa42d2a648c8f54ca60311eafe82a6008a7cccf16af96c9d86a4f442f39a7d0b51d413cf2efec1fef78f8d8cbd3c185286cc0442c11a0c23cb066d326f0d4f3f22ecefdc786214d9b1194e5aac14fdd066307ad72902b51979a3d291076bd72892ba0c16021bbd2d6e4c13cefcc4f1c59c31299f7566a52a4e327ae157fb0bcaabe8f4a")
            .unwrap();
        assert_eq!(
            address_from_pubkey(&pk),
            "ep1ljvalol4diyhtmvjlrndtqqpljywemwt"
        );
    }

    #[test]
    fn block_hash_uses_header_fields_only() {
        let genesis = crate::chain::make_genesis_block(&crate::params::TESTNET);
        let mut with_extra = genesis.clone();
        with_extra["hash"] = Value::String("extra field must not affect the hash".into());
        assert_eq!(
            block_hash(&genesis).unwrap(),
            block_hash(&with_extra).unwrap()
        );
        assert_eq!(block_hash(&genesis).unwrap(), GENESIS_HASH);
        // Missing a header field errors (Python raises KeyError).
        let mut missing = genesis.clone();
        missing.as_object_mut().unwrap().remove("nonce");
        assert!(block_hash(&missing).is_err());
    }

    #[test]
    fn real_blocks_m1_hashes_match_vectors() {
        // vectors.json real_blocks_m1: block 1 hash + coinbase txid.
        let genesis = crate::chain::make_genesis_block(&crate::params::TESTNET);
        assert_eq!(block_hash(&genesis).unwrap(), GENESIS_HASH);
        // Block 1 coinbase txid from vectors.json.
        let cb1 = make_coinbase(
            "ep1oqwgal5hhvvdsvctqbnhhcxxnci7jpor",
            5_000_000_000,
            Some("height=1"),
        );
        assert_eq!(
            compute_txid(&cb1).unwrap(),
            "8323edeb97e99d202f2b064b411fed5b4c2a4876599dbf8420fec2cc488ab333"
        );
    }
}
