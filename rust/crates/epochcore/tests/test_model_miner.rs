//! Full self-test for `epochcore::model` + `epochcore::miner`.
//!
//! Rust port of `tests/test_model_miner.py`. Covers the DONE criteria
//! from the task:
//!   1. determinism — same seed+input gives identical output across two
//!      separate fresh processes;
//!   2. different epoch seeds give different weights/outputs;
//!   3. `check_pow` accepts a mined block and rejects a tampered nonce;
//!   4. mining finds a valid block at 12 target bits in < 30 s
//!      single-threaded, against a mock template;
//!   5. the miner CLI starts and mines against a mock JSON-RPC server
//!      (no real node needed).
//!
//! No network beyond localhost, no real money, testnet only.
//!
//! Adaptation: the two-process determinism check spawns this same test
//! binary with an env var set, running a hidden probe test that prints
//! the model values (libtest runs one named test per child process).

#[path = "common.rs"]
mod common;

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use common::{bin_path, genesis_seed, MockNode};
use epochcore::miner;
use epochcore::model::{
    check_pow, derive_model, epoch_seed, model_forward, puzzle_digest,
};
use epochcore::types::{compute_txid, merkle_root};

const ADDRESS: &str = "ep1testminer00000000000000000000000000000000";

fn mock_template(height: u64, target_bits: i64) -> Value {
    json!({
        "height": height,
        "prev_hash": "00".repeat(32),
        "timestamp": 1796000000u64,
        "target_bits": target_bits,
        "txs": [],
        "coinbase_value": 5_000_000_000u64,
        "model_seed": hex::encode(genesis_seed()),
    })
}

fn check_pow_block(block: &Value, model: &epochcore::model::Model) -> bool {
    check_pow(
        block["prev_hash"].as_str().unwrap(),
        block["merkle_root"].as_str().unwrap(),
        block["timestamp"].as_u64().unwrap(),
        block["nonce"].as_u64().unwrap(),
        block["target_bits"].as_i64().unwrap(),
        model,
    )
}

fn genesis_model() -> epochcore::model::Model {
    derive_model(&genesis_seed())
}

// ---------------------------------------------------------------------------
// model
// ---------------------------------------------------------------------------

#[test]
fn model_determinism_same_process() {
    let m1 = genesis_model();
    let m2 = genesis_model();
    assert_eq!(m1, m2);
    let inp: [u8; 16] = std::array::from_fn(|i| i as u8);
    assert_eq!(model_forward(&m1, &inp), model_forward(&m2, &inp));
}

/// Hidden probe: when `EPOCH_MODEL_PROBE=1`, print the model values and
/// return without asserting. The two-process test below runs this test
/// in two fresh child processes and compares their stdout.
#[test]
fn two_process_determinism_probe() {
    if std::env::var("EPOCH_MODEL_PROBE").as_deref() != Ok("1") {
        return;
    }
    let m = genesis_model();
    println!("PROBE w1={:?} b1={:?} w2={:?} b2={:?}", m.w1[0][..4].to_vec(), m.b1, m.w2[0][..4].to_vec(), m.b2);
    println!(
        "PROBE forward_range16={}",
        hex::encode(model_forward(&m, &std::array::from_fn(|i| i as u8)))
    );
    println!(
        "PROBE forward_ff16={}",
        hex::encode(model_forward(&m, &[255u8; 16]))
    );
}

#[test]
fn model_two_process_determinism() {
    // Same seed+input in two FRESH processes -> identical output.
    let exe = std::env::current_exe().expect("current exe");
    let mut outs = Vec::new();
    for _ in 0..2 {
        let out = Command::new(&exe)
            .args(["two_process_determinism_probe", "--exact", "--nocapture"])
            .env("EPOCH_MODEL_PROBE", "1")
            .output()
            .expect("spawn probe process");
        assert!(out.status.success(), "probe failed: {:?}", out.status);
        let stdout = String::from_utf8(out.stdout).unwrap();
        let probe: Vec<&str> = stdout.lines().filter(|l| l.starts_with("PROBE ")).collect();
        assert_eq!(probe.len(), 3, "probe output: {stdout}");
        outs.push(probe.join("\n"));
    }
    assert_eq!(outs[0], outs[1]);
    // And it matches this process.
    let m = genesis_model();
    assert!(outs[0].contains(&hex::encode(model_forward(
        &m,
        &std::array::from_fn(|i| i as u8)
    ))));
}

#[test]
fn model_different_epoch_seeds_differ() {
    let m0 = derive_model(&epoch_seed(&[0u8; 32], 0));
    let m1 = derive_model(&epoch_seed(&[1u8; 32], 1));
    assert_ne!(m0, m1);
    let inp: [u8; 16] = std::array::from_fn(|i| i as u8);
    assert_ne!(model_forward(&m0, &inp), model_forward(&m1, &inp));
}

#[test]
fn model_forward_shape_and_range() {
    // `model_forward` takes `&[u8; 16]` and returns `[u8; 8]`, so the
    // shape is enforced by the type system; Python's 15-byte ValueError
    // case is unrepresentable in Rust and is covered by the type.
    let m = genesis_model();
    let out = model_forward(&m, &std::array::from_fn(|i| i as u8));
    assert_eq!(out.len(), 8);
}

#[test]
fn model_epoch_seed_rule() {
    use sha2::{Digest, Sha256};
    let seed0: [u8; 32] = Sha256::digest([0xab; 32]).into();
    assert_eq!(epoch_seed(&[0xab; 32], 0), seed0);
    assert_eq!(epoch_seed(&[0xab; 32], 3), seed0);
}

#[test]
fn model_puzzle_digest_nonce_sensitive() {
    let m = genesis_model();
    let d0 = puzzle_digest(&"00".repeat(32), &"11".repeat(32), 1796000000, 0, &m);
    let d1 = puzzle_digest(&"00".repeat(32), &"11".repeat(32), 1796000000, 1, &m);
    assert_eq!(d0.len(), 64);
    assert_ne!(d0, d1);
}

// ---------------------------------------------------------------------------
// miner
// ---------------------------------------------------------------------------

#[test]
fn miner_merkle_and_txid() {
    let ids: Vec<String> = (1..4).map(|i| format!("{i:064x}")).collect();
    assert_eq!(merkle_root(&ids[..1]), ids[0]);
    let expect = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(
            [hex::decode(&ids[0]).unwrap(), hex::decode(&ids[1]).unwrap()].concat(),
        ))
    };
    assert_eq!(merkle_root(&ids[..2]), expect);
    // Odd level duplicates the last node.
    let level2 = {
        use sha2::{Digest, Sha256};
        Sha256::digest(
            [hex::decode(&ids[2]).unwrap(), hex::decode(&ids[2]).unwrap()].concat(),
        )
        .to_vec()
    };
    let expect3 = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(
            [hex::decode(&expect).unwrap(), level2].concat(),
        ))
    };
    assert_eq!(merkle_root(&ids), expect3);
}

#[test]
fn miner_mine_12_bits_under_30s() {
    let model = genesis_model();
    let stop = AtomicBool::new(false);
    let t0 = Instant::now();
    let block = miner::mine_block(&mock_template(1, 12), &model, ADDRESS, &stop)
        .expect("mine_block finds a block");
    let dt = t0.elapsed();
    println!("  [INFO] 12-bit mine took {:.2}s nonce={}", dt.as_secs_f64(), block["nonce"]);
    assert!(dt < Duration::from_secs(30));
    assert!(check_pow_block(&block, &model));
}

#[test]
fn miner_check_pow_accepts_mined_rejects_tampered() {
    let model = genesis_model();
    let stop = AtomicBool::new(false);
    let block = miner::mine_block(&mock_template(1, 12), &model, ADDRESS, &stop)
        .expect("mine_block finds a block");
    assert!(check_pow_block(&block, &model));
    for tamper in [
        json!({"nonce": block["nonce"].as_u64().unwrap() + 1}),
        json!({"timestamp": block["timestamp"].as_u64().unwrap() + 1}),
        json!({"target_bits": 40}),
    ] {
        let mut t = block.clone();
        for (k, v) in tamper.as_object().unwrap() {
            t[k] = v.clone();
        }
        assert!(!check_pow_block(&t, &model), "tampered block passed: {t}");
    }
}

#[test]
fn miner_coinbase_and_merkle() {
    let model = genesis_model();
    let stop = AtomicBool::new(false);
    let block = miner::mine_block(&mock_template(1, 12), &model, ADDRESS, &stop)
        .expect("mine_block finds a block");
    assert_eq!(
        block["txs"][0],
        miner::build_coinbase(ADDRESS, 5_000_000_000, Some("height=1"))
    );
    assert_eq!(
        block["merkle_root"],
        json!(compute_txid(&block["txs"][0]).expect("coinbase txid"))
    );
}

#[test]
fn miner_stop_event() {
    let model = genesis_model();
    let stop = AtomicBool::new(true);
    assert!(miner::mine_block(&mock_template(1, 40), &model, ADDRESS, &stop).is_none());
}

// ---------------------------------------------------------------------------
// miner against mock RPC + CLI
// ---------------------------------------------------------------------------

#[test]
fn miner_mine_forever_against_mock_rpc() {
    let mut node = MockNode::new();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let url = node.url().to_string();
    let handle = std::thread::spawn(move || {
        miner::mine_forever(&url, ADDRESS, 1, &stop_clone);
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && node.accepted().len() < 2 {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        node.accepted().len() >= 2,
        "miner did not submit 2 valid blocks in 30s"
    );
    let model = genesis_model();
    for b in node.accepted() {
        assert!(check_pow_block(&b, &model));
    }
    println!(
        "  [INFO] mock RPC accepted {} blocks; heights {:?}",
        node.accepted().len(),
        node.accepted()
            .iter()
            .map(|b| b["height"].as_u64().unwrap())
            .collect::<Vec<_>>()
    );
    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    node.close();
}

#[test]
fn miner_cli_against_mock_rpc() {
    let mut node = MockNode::new();
    let mut child = Command::new(bin_path("epoch-miner"))
        .args(["--rpc-url", node.url(), "--address", ADDRESS])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn epoch-miner");
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && node.accepted().len() < 1 {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        node.accepted().len() >= 1,
        "CLI miner submitted no valid block in 30s"
    );
    let model = genesis_model();
    assert!(check_pow_block(&node.accepted()[0], &model));
    println!(
        "  [INFO] CLI mined height {} nonce {}",
        node.accepted()[0]["height"], node.accepted()[0]["nonce"]
    );
    let _ = child.kill();
    let _ = child.wait();
    node.close();
}
