//! End-to-end tests for `epochcore::crypto`, `epochcore::wallet` and the
//! `epoch-wallet` CLI — all against a mock RPC server (no node required).
//!
//! Rust port of `tests/test_crypto_wallet.py`. The mock RPC implements
//! `getbalance` / `listunspent` / `sendrawtransaction` and validates
//! submitted transactions server-side the way a node must under
//! docs/implementation.md §4: recompute the txid from the unsigned
//! skeleton, check each input's pubkey derives to the UTXO's address,
//! and verify each ML-DSA signature over the raw txid bytes.
//!
//! Adaptations from the Python suite (unavoidable, Rust is typed):
//! * `test_verify_never_raises`: Python passes `None` and `str` arguments
//!   to `verify`; those are unrepresentable in Rust, so the port checks
//!   the representable malformed inputs (wrong-length / empty / truncated
//!   keys and signatures) instead.
//! * `test_cli_with_venv_python_directly`: Python-specific (proves the
//!   CLI's venv bootstrap); there is no Rust equivalent — omitted.
//! * The keypair hex round-trip uses `crypto::keypair_to_hex` /
//!   `crypto::keypair_from_hex` (the Rust port of the same Python helpers).

#[path = "common.rs"]
mod common;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use serde_json::json;

use common::{bin_path, MockRpc, TempDir};
use epochcore::crypto;
use epochcore::types::compute_txid;
use epochcore::wallet::{self, Utxo, WALLET_FILENAME};

fn make_funded_wallet(tmp: &TempDir, amount_u: u64) -> (wallet::Wallet, Utxo) {
    let w = wallet::new_wallet(tmp.path()).expect("new wallet");
    let utxo = Utxo {
        txid: {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(b"mock-coinbase"))
        },
        vout: 0,
        amount: amount_u,
        address: w.address.clone(),
    };
    (w, utxo)
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(bin_path("epoch-wallet"))
        .args(args)
        .output()
        .expect("run epoch-wallet")
}

// ---------------------------------------------------------------------------
// crypto
// ---------------------------------------------------------------------------

#[test]
fn crypto_round_trip_and_tamper() {
    let (pk, sk) = crypto::generate_keypair();
    assert_eq!((pk.len(), sk.len()), (1952, 4032));
    let sig = crypto::sign(&sk, b"hello epoch").expect("sign");
    assert_eq!(sig.len(), 3309);
    assert!(crypto::verify(&pk, b"hello epoch", &sig));
    assert!(!crypto::verify(&pk, b"hello epocX", &sig));
    let mut tampered = sig.clone();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == 0 { 1 } else { 0 };
    assert!(!crypto::verify(&pk, b"hello epoch", &tampered));
}

#[test]
fn crypto_verify_never_raises() {
    let (pk, sk) = crypto::generate_keypair();
    let sig = crypto::sign(&sk, b"m").expect("sign");
    // Wrong-length pubkey / signature, empty inputs, truncated signature:
    // all must be plain `false`, never a panic. (Python also passes None
    // and str arguments; those are unrepresentable in Rust.)
    assert!(!crypto::verify(b"x", b"m", &sig));
    assert!(!crypto::verify(&pk, b"m", b"x"));
    assert!(!crypto::verify(&pk, b"m", &[]));
    assert!(!crypto::verify(&[], b"m", &sig));
    assert!(!crypto::verify(&pk, b"m", &sig[..sig.len() - 1]));
    assert!(!crypto::verify(&pk, b"m", &sig[..100]));
}

#[test]
fn crypto_address_formula() {
    use sha2::{Digest, Sha256};
    let (pk, _) = crypto::generate_keypair();
    let digest = Sha256::digest(&pk);
    let expected = format!(
        "ep1{}",
        data_encoding::BASE32_NOPAD.encode(&digest[..20]).to_ascii_lowercase()
    );
    let addr = crypto::address_from_pubkey(&pk).expect("address");
    assert_eq!(addr, expected);
    assert_eq!(addr.len(), 35);
    assert!(addr.starts_with("ep1"));
    assert_eq!(addr, crypto::address_from_pubkey(&pk).expect("address"));
}

#[test]
fn crypto_keypair_hex_round_trip() {
    let (pk, sk) = crypto::generate_keypair();
    let (pk_hex, sk_hex) = crypto::keypair_to_hex(&pk, &sk).expect("to hex");
    let (pk2, sk2) = crypto::keypair_from_hex(&pk_hex, &sk_hex).expect("from hex");
    assert_eq!((pk2, sk2), (pk, sk));
    assert!(crypto::keypair_from_hex("00", "00").is_err());
}

// ---------------------------------------------------------------------------
// wallet
// ---------------------------------------------------------------------------

#[test]
fn wallet_keystore_round_trip_and_mode() {
    let tmp = TempDir::new("w1");
    let w = wallet::new_wallet(tmp.path()).expect("new wallet");
    let path = tmp.path().join(WALLET_FILENAME);
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let loaded = wallet::load_wallet(tmp.path()).expect("load wallet");
    assert_eq!(loaded.address, w.address);
    assert_eq!(loaded.seckey, w.seckey);
    assert!(wallet::new_wallet(tmp.path()).is_err());
    assert!(wallet::load_wallet(&tmp.path().join("missing")).is_err());
}

#[test]
fn wallet_build_and_send_against_mock() {
    let tmp = TempDir::new("w2");
    let (w, utxo) = make_funded_wallet(&tmp, 10_000_000_000);
    let (recipient, _) = crypto::generate_keypair();
    let recipient_addr = crypto::address_from_pubkey(&recipient).expect("address");
    let mut rpc = MockRpc::new(vec![utxo]);
    assert_eq!(
        wallet::get_balance(rpc.url(), &w.address).expect("balance"),
        10_000_000_000
    );
    let tx = wallet::build_tx(
        rpc.url(),
        &w.address,
        &recipient_addr,
        3_000_000_000,
        &w.seckey,
        &w.pubkey,
    )
    .expect("build tx");
    assert_eq!(
        tx["outputs"],
        json!([
            {"address": recipient_addr, "amount": 3_000_000_000u64},
            {"address": w.address, "amount": 7_000_000_000u64},
        ])
    );
    let txid = compute_txid(&tx).expect("txid");
    assert_eq!(
        wallet::send_tx(rpc.url(), &tx).expect("send tx"),
        json!(txid)
    );
    assert_eq!(rpc.accepted().len(), 1);
    assert!(wallet::build_tx(
        rpc.url(),
        &w.address,
        &recipient_addr,
        10_000_000_001,
        &w.seckey,
        &w.pubkey,
    )
    .is_err());
    rpc.close();
}

#[test]
fn wallet_exact_amount_has_no_change_output() {
    let tmp = TempDir::new("w3");
    let (w, utxo) = make_funded_wallet(&tmp, 10_000_000_000);
    let (recipient, _) = crypto::generate_keypair();
    let mut rpc = MockRpc::new(vec![utxo]);
    let tx = wallet::build_tx(
        rpc.url(),
        &w.address,
        &crypto::address_from_pubkey(&recipient).expect("address"),
        10_000_000_000,
        &w.seckey,
        &w.pubkey,
    )
    .expect("build tx");
    assert_eq!(tx["outputs"].as_array().unwrap().len(), 1); // no change output
    assert_eq!(
        wallet::send_tx(rpc.url(), &tx).expect("send tx"),
        json!(compute_txid(&tx).expect("txid"))
    );
    rpc.close();
}

#[test]
fn wallet_build_tx_largest_first_skips_zero_utxos() {
    // UTXO selection: zero-value UTXOs are never selected; largest
    // first, so a spend on a chain littered with zero-value coinbases
    // stays to a few inputs (implementation.md §9 item (e)).
    let tmp = TempDir::new("w4");
    let w = wallet::new_wallet(tmp.path()).expect("new wallet");
    let (recipient, _) = crypto::generate_keypair();
    let recipient_addr = crypto::address_from_pubkey(&recipient).expect("address");
    let e: u64 = 100_000_000; // 1 EPOCH in uEPOCH
    // [0, 1, 5, 50, 50] EPOCH, as after the reward hits 0.
    let utxos: Vec<Utxo> = [0, 1, 5, 50, 50]
        .iter()
        .enumerate()
        .map(|(i, amt)| Utxo {
            txid: {
                use sha2::{Digest, Sha256};
                hex::encode(Sha256::digest(format!("utxo-{i}").as_bytes()))
            },
            vout: 0,
            amount: amt * e,
            address: w.address.clone(),
        })
        .collect();
    let mut rpc = MockRpc::new(utxos.clone());
    // Send 10 EPOCH: exactly one 50-EPOCH input, never a zero.
    let tx = wallet::build_tx(
        rpc.url(),
        &w.address,
        &recipient_addr,
        10 * e,
        &w.seckey,
        &w.pubkey,
    )
    .expect("build tx");
    assert_eq!(tx["inputs"].as_array().unwrap().len(), 1);
    assert_eq!(tx["inputs"][0]["txid"], json!(utxos[3].txid));
    assert_eq!(
        tx["outputs"],
        json!([
            {"address": recipient_addr, "amount": 10 * e},
            {"address": w.address, "amount": 40 * e},
        ])
    );
    assert_eq!(
        wallet::send_tx(rpc.url(), &tx).expect("send tx"),
        json!(compute_txid(&tx).expect("txid"))
    );
    // Send 60 EPOCH: needs two inputs -> the two largest.
    let tx2 = wallet::build_tx(
        rpc.url(),
        &w.address,
        &recipient_addr,
        60 * e,
        &w.seckey,
        &w.pubkey,
    )
    .expect("build tx2");
    assert_eq!(tx2["inputs"].as_array().unwrap().len(), 2);
    let inputs2: std::collections::HashSet<String> = tx2["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["txid"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        inputs2,
        [utxos[3].txid.clone(), utxos[4].txid.clone()]
            .into_iter()
            .collect()
    );
    assert_eq!(
        tx2["outputs"],
        json!([
            {"address": recipient_addr, "amount": 60 * e},
            {"address": w.address, "amount": 40 * e},
        ])
    );
    // Zero-value UTXOs alone are not spendable funds.
    let mut zero_only = MockRpc::new(vec![utxos[0].clone()]);
    let err = wallet::build_tx(
        zero_only.url(),
        &w.address,
        &recipient_addr,
        1 * e,
        &w.seckey,
        &w.pubkey,
    )
    .unwrap_err();
    assert!(err.contains("insufficient funds"), "err: {err}");
    zero_only.close();
    rpc.close();
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[test]
fn cli_new_address_balance_send_end_to_end() {
    let tmp = TempDir::new("cli1");
    let datadir = tmp.path().join("w1");
    let datadir_s = datadir.to_str().unwrap().to_string();
    let out = run_cli(&["new", "--datadir", &datadir_s]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Address: ep1"), "stdout: {stdout}");
    let addr = stdout
        .lines()
        .find(|l| l.starts_with("Address: "))
        .unwrap()
        .strip_prefix("Address: ")
        .unwrap()
        .trim()
        .to_string();

    let out = run_cli(&["address", "--datadir", &datadir_s]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), addr);

    // Fund the address in the mock RPC, then balance + send via CLI.
    let (recipient, _) = crypto::generate_keypair();
    let recipient_addr = crypto::address_from_pubkey(&recipient).expect("address");
    let utxo = Utxo {
        txid: {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(b"mock-coinbase"))
        },
        vout: 0,
        amount: 10_000_000_000,
        address: addr.clone(),
    };
    let mut rpc = MockRpc::new(vec![utxo]);
    let out = run_cli(&["balance", &addr, "--rpc-url", rpc.url()]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("10000000000 uEPOCH (100 EPOCH)"),
        "stdout: {stdout}"
    );

    let out = run_cli(&[
        "send",
        "--to",
        &recipient_addr,
        "--amount",
        "30",
        "--datadir",
        &datadir_s,
        "--rpc-url",
        rpc.url(),
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Submitted."), "stdout: {stdout}");
    assert_eq!(rpc.accepted().len(), 1);
    let tx = &rpc.accepted()[0];
    assert_eq!(
        tx["outputs"][0],
        json!({"address": recipient_addr, "amount": 3_000_000_000u64})
    );
    rpc.close();
}

#[test]
fn cli_send_rejects_bad_amounts() {
    let tmp = TempDir::new("cli2");
    let datadir = tmp.path().join("w2");
    let datadir_s = datadir.to_str().unwrap().to_string();
    let out = run_cli(&["new", "--datadir", &datadir_s]);
    assert!(out.status.success());
    let (recipient, _) = crypto::generate_keypair();
    let to = crypto::address_from_pubkey(&recipient).expect("address");
    let mut rpc = MockRpc::new(vec![]);
    for bad in ["0", "-1", "0.000000001", "abc", "1.000000001"] {
        let out = run_cli(&[
            "send",
            "--to",
            &to,
            "--amount",
            bad,
            "--datadir",
            &datadir_s,
            "--rpc-url",
            rpc.url(),
        ]);
        assert!(!out.status.success(), "amount {bad:?} was accepted");
        assert!(
            String::from_utf8(out.stderr).unwrap().contains("error:"),
            "amount {bad:?}: no error: prefix"
        );
    }
    assert_eq!(rpc.accepted().len(), 0);
    rpc.close();
}
