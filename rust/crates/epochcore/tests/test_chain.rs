//! Self-test for epochcore chain / net / rpc (testnet).
//!
//! Rust port of `src/test_chain.py` (92 checks). Uses the REAL
//! `epochcore::crypto` / `epochcore::model` / `epochcore::miner` modules
//! (no stubs). Covers:
//!   genesis, valid block + spend, invalid blocks (bad PoW, bad reward,
//!   bad sig, double-spend), difficulty adjustment (unit + live),
//!   halving (50 -> 25 at height 100), reorg to a longer valid chain,
//!   persistence/replay, RPC methods, P2P sync between two nodes, and a
//!   deep-fork P2P reorg (fork diverging below the tip, over the wire).
//!
//! ASSUMED API CONTRACT (chain worker — see `crates/epochcore/src/net.rs`
//! and `rpc.rs`, which were written against the same Python-shaped API):
//! * `ChainState::new(params::TESTNET, Option<PathBuf>)`
//! * `chain.height() -> u64`, `chain.tip_hash() -> Option<String>`
//! * `chain.blocks: Vec<Value>` (pub field, indexed by height),
//!   `chain.block_by_hash: HashMap<String, usize>` (pub field),
//!   `chain.mempool` (pub map, txid -> tx)
//! * `chain.get_balance(&str) -> u64`,
//!   `chain.list_unspent(&str) -> Vec<Value>`
//! * `chain.validate_block(&Value) -> (bool, Option<String>)`,
//!   `chain.add_block(Value) -> (bool, Option<String>)`,
//!   `chain.reorg_to_chain(Vec<Value>) -> (bool, Option<String>)`,
//!   `chain.add_to_mempool(Value) -> (bool, Option<String>, Option<String>)`,
//!   `chain.getblocktemplate(Option<&str>) -> Value`
//! * `chain.model_for_height(u64) -> Result<Model, String>`,
//!   `chain.model_seed_for_height(u64) -> String`,
//!   `chain.next_target_bits(Option<u64>) -> i64`
//! * `chain::compute_next_bits(&ChainParams, &[Value], u64) -> i64`,
//!   `chain::rounded_log2_ratio(u64, u64) -> i64`
//! * `types::block_hash(&Value) -> Result<String, String>`,
//!   `types::compute_txid(&Value) -> Result<String, String>`
//! If any of these land with a different shape, the call sites here need
//! the corresponding one-line fix — the checks themselves are unchanged.

#[path = "common.rs"]
mod common;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use common::TempDir;
use epochcore::chain::{compute_next_bits, rounded_log2_ratio, ChainState};
use epochcore::crypto;
use epochcore::miner;
use epochcore::model::check_pow;
use epochcore::net::P2PNode;
use epochcore::params::{self, GENESIS_ADDRESS};
use epochcore::rpc::RPCServer;
use epochcore::types::{compute_txid};

type Chain = Arc<Mutex<ChainState>>;

/// Check collector mirroring `test_chain.py`'s `check()` + summary.
struct Checks {
    passed: usize,
    failed: Vec<String>,
}

impl Checks {
    fn new() -> Self {
        Checks {
            passed: 0,
            failed: Vec::new(),
        }
    }

    fn check(&mut self, name: &str, cond: bool) {
        if cond {
            self.passed += 1;
        } else {
            println!("  [FAIL] {name}");
            self.failed.push(name.to_string());
        }
    }

    fn finish(self, section: &str) {
        assert!(
            self.failed.is_empty(),
            "{section}: {}/{} checks failed: {:?}",
            self.failed.len(),
            self.passed + self.failed.len(),
            self.failed
        );
        println!("{section}: {}/{} passed", self.passed, self.passed);
    }
}

fn new_chain() -> Chain {
    Arc::new(Mutex::new(ChainState::new(params::TESTNET, None)))
}

fn lock(chain: &Chain) -> std::sync::MutexGuard<'_, ChainState> {
    chain.lock().unwrap_or_else(|e| e.into_inner())
}

fn tx_fee(chain: &Chain, tx: &Value) -> u64 {
    let total_in: u64 = tx["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|inp| {
            let pk = hex::decode(inp["pubkey"].as_str().unwrap()).unwrap();
            let addr = crypto::address_from_pubkey(&pk).expect("input address");
            lock(chain)
                .list_unspent(&addr)
                .iter()
                .find(|u| u["txid"] == inp["txid"] && u["vout"] == inp["vout"])
                .and_then(|u| u["amount"].as_u64())
                .unwrap_or(0)
        })
        .sum();
    let total_out: u64 = tx["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["amount"].as_u64().unwrap())
        .sum();
    total_in - total_out
}

/// Mine the next block on `chain` with a controlled timestamp.
fn mine_on(
    chain: &Chain,
    address: &str,
    timestamp: Option<u64>,
    txs: Option<Vec<Value>>,
    coinbase_value: Option<u64>,
) -> Value {
    let txs = txs.unwrap_or_default();
    let fees: u64 = txs.iter().map(|tx| tx_fee(chain, tx)).sum();
    let (tpl, model) = {
        let c = lock(chain);
        let height = c.height() + 1;
        let prev_hash = c.tip_hash().expect("tip hash");
        let ts = timestamp.unwrap_or_else(|| {
            c.blocks.last().unwrap()["timestamp"].as_u64().unwrap() + 10
        });
        let target_bits = c.next_target_bits(Some(height));
        let cb = coinbase_value
            .unwrap_or_else(|| params::block_reward(&params::TESTNET, height) + fees);
        let mut tpl = json!({
            "height": height,
            "prev_hash": prev_hash,
            "timestamp": ts,
            "target_bits": target_bits,
            "txs": txs,
            "coinbase_value": cb,
        });
        tpl["model_seed"] = Value::String(c.model_seed_for_height(height));
        let model = c.model_for_height(height).expect("model_for_height");
        (tpl, model)
    };
    let stop = AtomicBool::new(false);
    miner::mine_block(&tpl, &model, address, &stop).expect("miner failed")
}

/// Build a signed tx spending `utxo_key` (txid, vout).
fn signed_spend(
    chain: &Chain,
    sk: &[u8],
    pk: &[u8],
    utxo_key: (&str, u64),
    to_address: &str,
    amount: u64,
) -> Value {
    let (txid, vout) = utxo_key;
    let from_address = crypto::address_from_pubkey(pk).expect("from address");
    let value = lock(chain)
        .list_unspent(&from_address)
        .iter()
        .find(|u| u["txid"] == txid && u["vout"] == vout)
        .and_then(|u| u["amount"].as_u64())
        .expect("utxo exists");
    let change = value - amount;
    let mut outputs = vec![json!({"address": to_address, "amount": amount})];
    if change > 0 {
        outputs.push(json!({"address": from_address, "amount": change}));
    }
    let mut tx = json!({
        "inputs": [{"txid": txid, "vout": vout, "pubkey": hex::encode(pk), "sig": ""}],
        "outputs": outputs,
    });
    let txid_new = compute_txid(&tx).expect("txid");
    let sig = crypto::sign(sk, &hex::decode(&txid_new).expect("txid hex")).expect("sign");
    tx["inputs"][0]["sig"] = Value::String(hex::encode(sig));
    tx
}

fn keys() -> (Vec<u8>, Vec<u8>, String) {
    let (pk, sk) = crypto::generate_keypair();
    let addr = crypto::address_from_pubkey(&pk).expect("address");
    (pk, sk, addr)
}

// ---- 1. genesis ----------------------------------------------------------

#[test]
fn section_01_genesis() {
    let mut ck = Checks::new();
    let c = new_chain();
    let (miner_pk, _miner_sk, miner_addr) = keys();
    let _ = miner_pk;
    let _ = miner_addr;
    ck.check("genesis height is 0", lock(&c).height() == 0);
    ck.check(
        "genesis balance is 50 EPOCH",
        lock(&c).get_balance(GENESIS_ADDRESS) == 5_000_000_000,
    );
    let genesis = lock(&c).blocks[0].clone();
    ck.check("genesis validates", lock(&c).validate_block(&genesis).0);
    ck.check(
        "reward @0 = 50 EPOCH",
        params::block_reward(&params::TESTNET, 0) == 5_000_000_000,
    );
    ck.check(
        "reward @99 = 50 EPOCH",
        params::block_reward(&params::TESTNET, 99) == 5_000_000_000,
    );
    ck.check(
        "reward @100 = 25 EPOCH",
        params::block_reward(&params::TESTNET, 100) == 2_500_000_000,
    );
    ck.check(
        "reward @200 = 12.5 EPOCH",
        params::block_reward(&params::TESTNET, 200) == 1_250_000_000,
    );
    ck.check(
        "reward @33 halvings = 0",
        params::block_reward(&params::TESTNET, 33 * 100) == 0,
    );
    ck.finish("section 1 genesis");
}

// ---- 2. valid block appends, UTXO updates --------------------------------

#[test]
fn section_02_valid_block_and_spend() {
    let mut ck = Checks::new();
    let (miner_pk, miner_sk, miner_addr) = keys();
    let (_other_pk, _other_sk, other_addr) = keys();
    let c = new_chain();

    let b1 = mine_on(&c, &miner_addr, None, None, None);
    let (ok, err) = lock(&c).add_block(b1.clone());
    ck.check("valid block 1 appends", ok);
    if !ok {
        println!("  [INFO] add_block err: {err:?}");
    }
    ck.check(
        "miner balance after block 1",
        lock(&c).get_balance(&miner_addr) == 5_000_000_000,
    );
    let cb_txid = compute_txid(&b1["txs"][0]).expect("cb txid");
    let spend = signed_spend(&c, &miner_sk, &miner_pk, (&cb_txid, 0), &other_addr, 1_000_000_000);
    let (ok, err, _) = lock(&c).add_to_mempool(spend.clone());
    ck.check("spend tx enters mempool", ok);
    if !ok {
        println!("  [INFO] add_to_mempool err: {err:?}");
    }
    let tpl = lock(&c).getblocktemplate(Some(&miner_addr));
    ck.check(
        "template includes mempool tx",
        tpl["txs"].as_array().map(|a| a.len()).unwrap_or(0) == 1,
    );
    ck.check(
        "template carries model_seed",
        tpl["model_seed"].as_str().map(|s| s.len()).unwrap_or(0) == 64,
    );
    let tpl_height = tpl["height"].as_u64().unwrap();
    ck.check(
        "template model_seed matches chain",
        tpl["model_seed"].as_str()
            == Some(lock(&c).model_seed_for_height(tpl_height).as_str()),
    );
    let b2 = mine_on(&c, &miner_addr, None, Some(vec![spend]), None);
    let (ok, err) = lock(&c).add_block(b2.clone());
    ck.check("valid block 2 (with spend) appends", ok);
    if !ok {
        println!("  [INFO] add_block err: {err:?}");
    }
    ck.check(
        "recipient got 10 EPOCH",
        lock(&c).get_balance(&other_addr) == 1_000_000_000,
    );
    ck.check(
        "miner kept 40 + 50 EPOCH",
        lock(&c).get_balance(&miner_addr) == 9_000_000_000,
    );
    ck.check(
        "coinbase txids are unique per block (height message)",
        compute_txid(&b1["txs"][0]).expect("txid")
            != compute_txid(&b2["txs"][0]).expect("txid"),
    );
    ck.check("mempool drained by block", lock(&c).mempool.is_empty());
    ck.finish("section 2 valid block + spend");
}

// ---- 3. invalid blocks rejected, tip unchanged ---------------------------

#[test]
fn section_03_invalid_blocks() {
    let mut ck = Checks::new();
    let (miner_pk, miner_sk, miner_addr) = keys();
    let (_other_pk, _other_sk, other_addr) = keys();
    let c = new_chain();
    let b1 = mine_on(&c, &miner_addr, None, None, None);
    assert!(lock(&c).add_block(b1.clone()).0);
    let spend = {
        let cb_txid = compute_txid(&b1["txs"][0]).expect("cb txid");
        signed_spend(&c, &miner_sk, &miner_pk, (&cb_txid, 0), &other_addr, 1_000_000_000)
    };
    let b2 = mine_on(&c, &miner_addr, None, Some(vec![spend]), None);
    assert!(lock(&c).add_block(b2.clone()).0);

    let tip_before = lock(&c).tip_hash().expect("tip");
    let h_before = lock(&c).height();
    // NOTE: never hold two locks on the same chain in one expression,
    // and never pass `lock(&c)` as a call argument to a function that
    // locks the same chain — the argument guard lives until the end of
    // the `let` statement (i.e. through the whole call) and `Mutex` is
    // non-reentrant, so the callee's lock blocks forever. Bind every
    // locked read to a local first (this hung section 3 for 8+ minutes
    // before the fix: `lock(&c).height()` as a `mine_on` argument).
    let mut expect_reject = |ck: &mut Checks, name: &str, block: Value| {
        let (ok, _err) = lock(&c).add_block(block);
        ck.check(&format!("reject: {name}"), !ok);
        let (tip_now, h_now) = {
            let g = lock(&c);
            (g.tip_hash().expect("tip"), g.height())
        };
        ck.check(
            &format!("tip unchanged after {name}"),
            tip_now == tip_before && h_now == h_before,
        );
    };

    // 3a. bad PoW: take a validly mined block, walk nonce until PoW fails.
    let good = mine_on(&c, &miner_addr, None, None, None);
    let height = good["height"].as_u64().unwrap();
    let model = lock(&c).model_for_height(height).expect("model");
    let mut nonce = good["nonce"].as_u64().unwrap() + 1;
    while check_pow(
        good["prev_hash"].as_str().unwrap(),
        good["merkle_root"].as_str().unwrap(),
        good["timestamp"].as_u64().unwrap(),
        nonce,
        good["target_bits"].as_i64().unwrap(),
        &model,
    ) {
        nonce += 1;
    }
    let mut bad = good.clone();
    bad["nonce"] = json!(nonce);
    expect_reject(&mut ck, "bad PoW", bad);
    // 3b. bad reward: coinbase pays reward+1 (mined validly, so PoW passes).
    let next_h = lock(&c).height() + 1;
    let bad_cb = mine_on(
        &c,
        &miner_addr,
        None,
        None,
        Some(params::block_reward(&params::TESTNET, next_h) + 1),
    );
    expect_reject(&mut ck, "bad coinbase reward", bad_cb);
    // 3c. bad sig: spend with a tampered signature.
    let cb2_txid = compute_txid(&b2["txs"][0]).expect("cb2 txid");
    let mut bad_spend = signed_spend(
        &c,
        &miner_sk,
        &miner_pk,
        (&cb2_txid, 0),
        &other_addr,
        500_000_000,
    );
    let sig = bad_spend["inputs"][0]["sig"].as_str().unwrap().to_string();
    let last = sig.chars().last().unwrap();
    let tampered = format!("{}{}", &sig[..sig.len() - 1], if last == '0' { '1' } else { '0' });
    bad_spend["inputs"][0]["sig"] = Value::String(tampered);
    let bad_block = mine_on(&c, &miner_addr, None, Some(vec![bad_spend]), None);
    expect_reject(&mut ck, "bad signature", bad_block);
    // 3d. double-spend within one block: two txs, same input.
    let spend_a = signed_spend(
        &c,
        &miner_sk,
        &miner_pk,
        (&cb2_txid, 0),
        &other_addr,
        100_000_000,
    );
    let spend_b = signed_spend(
        &c,
        &miner_sk,
        &miner_pk,
        (&cb2_txid, 0),
        &miner_addr,
        100_000_000,
    );
    let ds_block = mine_on(&c, &miner_addr, None, Some(vec![spend_a, spend_b]), None);
    expect_reject(&mut ck, "double-spend in block", ds_block);
    // 3e. wrong prev_hash / wrong target_bits.
    let mut wrong_prev = mine_on(&c, &miner_addr, None, None, None);
    wrong_prev["prev_hash"] = Value::String("00".repeat(32));
    expect_reject(&mut ck, "wrong prev_hash", wrong_prev);
    let mut wrong_bits = mine_on(&c, &miner_addr, None, None, None);
    wrong_bits["target_bits"] = json!(wrong_bits["target_bits"].as_i64().unwrap() + 1);
    expect_reject(&mut ck, "wrong target_bits", wrong_bits);
    ck.finish("section 3 invalid blocks");
}

// ---- 4. difficulty ---------------------------------------------------------

#[test]
fn section_04_difficulty() {
    let mut ck = Checks::new();
    ck.check("log2(1)=0", rounded_log2_ratio(200, 200) == 0);
    ck.check("log2(2)=1", rounded_log2_ratio(400, 200) == 1);
    ck.check("log2(1/2)=-1", rounded_log2_ratio(100, 200) == -1);
    ck.check("log2(19/200) rounds to -3", rounded_log2_ratio(19, 200) == -3);
    ck.check("log2(1900/200) rounds to 3", rounded_log2_ratio(1900, 200) == 3);
    ck.check("log2(190/200) rounds to 0", rounded_log2_ratio(190, 200) == 0);
    ck.check("log2(1.5) rounds to 1", rounded_log2_ratio(3, 2) == 1);
    ck.check("log2(1.4) rounds to 0", rounded_log2_ratio(7, 5) == 0);

    fn synthetic_chain(n: u64, ts_step: u64, bits: i64) -> Vec<Value> {
        let mut blocks = Vec::new();
        let mut ts = params::TESTNET.genesis_time;
        for h in 0..n {
            blocks.push(json!({"height": h, "timestamp": ts, "target_bits": bits}));
            ts += ts_step;
        }
        blocks
    }

    let fast = synthetic_chain(20, 1, 12);
    ck.check(
        "fast window (19s vs 200s) -> bits 11",
        compute_next_bits(&params::TESTNET, &fast, 20) == 11,
    );
    let slow = synthetic_chain(20, 100, 12);
    ck.check(
        "slow window (1900s vs 200s) -> bits 13",
        compute_next_bits(&params::TESTNET, &slow, 20) == 13,
    );
    let steady = synthetic_chain(20, 10, 12);
    ck.check(
        "steady window (190s vs 200s) -> bits unchanged",
        compute_next_bits(&params::TESTNET, &steady, 20) == 12,
    );
    ck.check(
        "mid-window height keeps bits",
        compute_next_bits(&params::TESTNET, &steady, 10) == 12,
    );

    // Live: 20 blocks 1s apart -> bits drop 12 -> 11 at height 20.
    let (_pk, _sk, miner_addr) = keys();
    let c_fast = new_chain();
    let mut ts = lock(&c_fast).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    for _ in 0..20 {
        ts += 1;
        let blk = mine_on(&c_fast, &miner_addr, Some(ts), None, None);
        assert!(lock(&c_fast).add_block(blk).0);
    }
    ck.check("live fast chain: height 20", lock(&c_fast).height() == 20);
    ck.check(
        "live fast chain: next bits 11",
        lock(&c_fast).next_target_bits(None) == 11,
    );
    // Live: 20 blocks 100s apart -> bits rise 12 -> 13 at height 20.
    let c_slow = new_chain();
    let mut ts = lock(&c_slow).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    for _ in 0..20 {
        ts += 100;
        let blk = mine_on(&c_slow, &miner_addr, Some(ts), None, None);
        assert!(lock(&c_slow).add_block(blk).0);
    }
    ck.check(
        "live slow chain: next bits 13",
        lock(&c_slow).next_target_bits(None) == 13,
    );
    ck.finish("section 4 difficulty");
}

// ---- 5. halving, live ------------------------------------------------------

#[test]
fn section_05_halving() {
    let mut ck = Checks::new();
    let (_pk, _sk, miner_addr) = keys();
    let c = new_chain();
    let mut ts = lock(&c).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    for _ in 0..101 {
        ts += 10;
        let blk = mine_on(&c, &miner_addr, Some(ts), None, None);
        assert!(lock(&c).add_block(blk).0);
    }
    ck.check("halving chain: height 101", lock(&c).height() == 101);
    ck.check(
        "block 100 coinbase is 25 EPOCH",
        lock(&c).blocks[100]["txs"][0]["outputs"][0]["amount"] == json!(2_500_000_000u64),
    );
    ck.check(
        "block 99 coinbase is 50 EPOCH",
        lock(&c).blocks[99]["txs"][0]["outputs"][0]["amount"] == json!(5_000_000_000u64),
    );
    ck.check(
        "miner balance after 101 blocks = 99*50 + 2*25 EPOCH",
        lock(&c).get_balance(&miner_addr) == 99 * 5_000_000_000 + 2 * 2_500_000_000,
    );
    let cb_txids: Vec<String> = lock(&c)
        .blocks
        .iter()
        .map(|b| compute_txid(&b["txs"][0]).expect("cb txid"))
        .collect();
    let uniq: std::collections::HashSet<&String> = cb_txids.iter().collect();
    ck.check("all 102 coinbase txids unique", uniq.len() == 102);
    ck.check(
        "miner has 101 unspent outputs",
        lock(&c).list_unspent(&miner_addr).len() == 101,
    );
    ck.finish("section 5 halving");
}

// ---- 6. reorg ---------------------------------------------------------------

#[test]
fn section_06_reorg() {
    let mut ck = Checks::new();
    let (_pk, _sk, miner_addr) = keys();
    let main = new_chain();
    let mut ts = lock(&main).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    for _ in 0..5 {
        ts += 10;
        let blk = mine_on(&main, &miner_addr, Some(ts), None, None);
        assert!(lock(&main).add_block(blk).0);
    }
    let main_miner_bal = lock(&main).get_balance(&miner_addr);
    ck.check(
        "main chain height 5",
        lock(&main).height() == 5 && main_miner_bal == 25_000_000_000,
    );
    // Fork from height 3, mine 3 blocks (heights 4,5,6) to another address.
    let fork = new_chain();
    for blk in lock(&main).blocks[1..4].to_vec() {
        assert!(lock(&fork).add_block(blk).0);
    }
    let (_fpk, _fsk, fork_addr) = keys();
    let mut ts = lock(&fork).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    let mut fork_blocks = Vec::new();
    for _ in 0..3 {
        ts += 10;
        let blk = mine_on(&fork, &fork_addr, Some(ts), None, None);
        assert!(lock(&fork).add_block(blk.clone()).0);
        fork_blocks.push(blk);
    }
    let mut candidate: Vec<Value> = lock(&main).blocks[..4].to_vec();
    candidate.extend(fork_blocks.iter().cloned());
    let (ok, err) = lock(&main).reorg_to_chain(candidate);
    ck.check("reorg to longer fork succeeds", ok);
    if !ok {
        println!("  [INFO] reorg err: {err:?}");
    }
    ck.check("reorg tip is height 6", lock(&main).height() == 6);
    ck.check(
        "reorg: fork miner has 3x50 EPOCH",
        lock(&main).get_balance(&fork_addr) == 15_000_000_000,
    );
    ck.check(
        "reorg: old fork blocks' rewards gone",
        lock(&main).get_balance(&miner_addr) == 3 * 5_000_000_000,
    );
    // Reorg rejects a shorter chain: build a 6-block chain (heights 0..5).
    let c_half = new_chain();
    let mut ts = lock(&c_half).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    for _ in 0..5 {
        ts += 10;
        let blk = mine_on(&c_half, &miner_addr, Some(ts), None, None);
        assert!(lock(&c_half).add_block(blk).0);
    }
    let shorter: Vec<Value> = lock(&c_half).blocks[..6].to_vec();
    let (ok, _err) = lock(&main).reorg_to_chain(shorter);
    ck.check("reorg rejects shorter chain", !ok);
    let mut bad_candidate: Vec<Value> = lock(&main).blocks.clone();
    let mut bad_tip = fork_blocks.last().unwrap().clone();
    bad_tip["height"] = json!(999u64);
    bad_candidate.push(bad_tip);
    let (ok, _err) = lock(&main).reorg_to_chain(bad_candidate);
    ck.check("reorg rejects invalid longer chain", !ok);
    ck.finish("section 6 reorg");
}

// ---- 7. persistence / replay ----------------------------------------------

#[test]
fn section_07_persistence() {
    let mut ck = Checks::new();
    let (_pk, _sk, miner_addr) = keys();
    let tmp = TempDir::new("chain-persist");
    let dd = tmp.path().join("datadir");
    let persisted = Arc::new(Mutex::new(ChainState::new(params::TESTNET, Some(dd.clone()))));
    let mut ts = lock(&persisted).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    for _ in 0..2 {
        ts += 10;
        let blk = mine_on(&persisted, &miner_addr, Some(ts), None, None);
        assert!(lock(&persisted).add_block(blk).0);
    }
    ck.check("blocks.jsonl written", dd.join("blocks.jsonl").exists());
    let persisted_bal = lock(&persisted).get_balance(&miner_addr);
    let persisted_tip = lock(&persisted).tip_hash().expect("tip");
    drop(persisted);
    let reopened = Arc::new(Mutex::new(ChainState::new(params::TESTNET, Some(dd))));
    ck.check("replayed chain height 2", lock(&reopened).height() == 2);
    ck.check(
        "replayed balances match",
        lock(&reopened).get_balance(&miner_addr) == persisted_bal
            && persisted_bal == 10_000_000_000,
    );
    ck.check(
        "replayed tip hash matches",
        lock(&reopened).tip_hash().expect("tip") == persisted_tip,
    );
    ck.finish("section 7 persistence");
}

// ---- 8. RPC -----------------------------------------------------------------

#[test]
fn section_08_rpc() {
    let mut ck = Checks::new();
    let (miner_pk, miner_sk, miner_addr) = keys();
    let (_other_pk, _other_sk, other_addr) = keys();
    let tmp = TempDir::new("chain-rpc");
    let dd = tmp.path().join("datadir");
    let rpc_chain = Arc::new(Mutex::new(ChainState::new(params::TESTNET, Some(dd))));
    let rpc = RPCServer::new(Arc::clone(&rpc_chain), None, "127.0.0.1", 19399)
        .expect("RPCServer::new");
    rpc.start().expect("RPC start");
    let url = "http://127.0.0.1:19399";
    // Wait for the listener to be up.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if miner::rpc_call(url, "getblockcount", json!([])).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let call = |method: &str, params: Value| miner::rpc_call(url, method, params);

    let r = call("getblockcount", json!([])).expect("getblockcount");
    ck.check("RPC getblockcount = 1", r == json!(1));
    let r = call("getbestblockhash", json!([])).expect("getbestblockhash");
    ck.check(
        "RPC getbestblockhash = tip",
        r == json!(lock(&rpc_chain).tip_hash().expect("tip")),
    );
    let r = call("getblock", json!([0])).expect("getblock");
    ck.check("RPC getblock 0", r["height"] == json!(0));
    let r = call("getbalance", json!([GENESIS_ADDRESS])).expect("getbalance");
    ck.check("RPC getbalance genesis", r == json!(5_000_000_000u64));
    let r = call("listunspent", json!([GENESIS_ADDRESS])).expect("listunspent");
    let lu = r.clone();
    ck.check(
        "RPC listunspent genesis: 1 entry, 50 EPOCH",
        lu == json!([{
            "txid": compute_txid(&lock(&rpc_chain).blocks[0]["txs"][0]).expect("txid"),
            "vout": 0,
            "amount": 5_000_000_000u64,
            "address": GENESIS_ADDRESS,
        }]),
    );
    let r = call("listunspent", json!([miner_addr])).expect("listunspent miner");
    ck.check("RPC listunspent empty address", r == json!([]));
    let r = call("listunspent", json!([]));
    ck.check("RPC listunspent without address errors", r.is_err());
    let r = call("getblocktemplate", json!([miner_addr])).expect("getblocktemplate");
    let tpl = r.clone();
    ck.check("RPC getblocktemplate height 1", tpl["height"] == json!(1));
    ck.check(
        "RPC getblocktemplate model_seed present",
        tpl["model_seed"].as_str().map(|s| s.len()).unwrap_or(0) == 64,
    );
    let blk = mine_on(&rpc_chain, &miner_addr, None, None, None);
    let r = call("submitblock", json!([blk.clone()])).expect("submitblock");
    ck.check("RPC submitblock accepted", r["accepted"] == json!(true));
    let r = call("getblockcount", json!([])).expect("getblockcount");
    ck.check("RPC getblockcount = 2 after submit", r == json!(2));
    let r = call("listunspent", json!([miner_addr])).expect("listunspent miner");
    let lu = r.clone();
    ck.check(
        "RPC listunspent miner: 1 entry, 50 EPOCH",
        lu == json!([{
            "txid": compute_txid(&blk["txs"][0]).expect("txid"),
            "vout": 0,
            "amount": 5_000_000_000u64,
            "address": miner_addr,
        }]),
    );
    let r = call("submitblock", json!([blk])).expect("submitblock dup");
    ck.check("RPC submitblock duplicate rejected", r["accepted"] == json!(false));
    // sendrawtransaction: valid spend, then an invalid one.
    let cb_txid = compute_txid(&lock(&rpc_chain).blocks[1]["txs"][0]).expect("cb txid");
    let spend2 = signed_spend(
        &rpc_chain,
        &miner_sk,
        &miner_pk,
        (&cb_txid, 0),
        &other_addr,
        2_000_000_000,
    );
    let spend2_txid = compute_txid(&spend2).expect("spend txid");
    let r = call("sendrawtransaction", json!([spend2.clone()]));
    ck.check(
        "RPC sendrawtransaction returns txid",
        r.as_ref().map(|v| v == &json!(spend2_txid)).unwrap_or(false),
    );
    let r = call("sendrawtransaction", json!([spend2]));
    ck.check("RPC sendrawtransaction duplicate errors", r.is_err());
    let r = call("nosuchmethod", json!([]));
    ck.check("RPC unknown method errors", r.is_err());
    rpc.stop();
    ck.finish("section 8 RPC");
}

// ---- 9. P2P sync -------------------------------------------------------------

#[test]
fn section_09_p2p_sync() {
    let mut ck = Checks::new();
    let (_pk, _sk, miner_addr) = keys();
    let node_a = new_chain();
    let node_b = new_chain();
    let mut ts = lock(&node_a).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    for _ in 0..3 {
        ts += 10;
        let blk = mine_on(&node_a, &miner_addr, Some(ts), None, None);
        assert!(lock(&node_a).add_block(blk).0);
    }
    let p2p_a = P2PNode::new(Arc::clone(&node_a), "127.0.0.1", 19433, vec![]);
    let p2p_b = P2PNode::new(
        Arc::clone(&node_b),
        "127.0.0.1",
        19434,
        vec!["127.0.0.1:19433".to_string()],
    );
    p2p_a.start().expect("p2p A start");
    p2p_b.start().expect("p2p B start");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && lock(&node_b).height() < 3 {
        std::thread::sleep(Duration::from_millis(200));
    }
    ck.check(
        "P2P: node B synced to height 3",
        lock(&node_b).height() == 3,
    );
    let (tip_b, tip_a) = {
        let b = lock(&node_b).tip_hash();
        let a = lock(&node_a).tip_hash();
        (b, a)
    };
    ck.check("P2P: node B tip matches A", tip_b == tip_a);
    let (bal_b, bal_a) = {
        let b = lock(&node_b).get_balance(&miner_addr);
        let a = lock(&node_a).get_balance(&miner_addr);
        (b, a)
    };
    ck.check("P2P: node B balances match A", bal_b == bal_a);
    ck.check("P2P: peers connected", p2p_b.peer_count() >= 1);
    p2p_a.stop();
    p2p_b.stop();
    ck.finish("section 9 P2P sync");
}

// ---- 10. deep-fork P2P reorg -------------------------------------------------

#[test]
fn section_10_deep_fork_p2p_reorg() {
    let mut ck = Checks::new();
    let (_pk, _sk, miner_addr) = keys();
    // node_a / node_b synced at height 3 with the same tip (as in §9).
    let node_a = new_chain();
    let node_b = new_chain();
    let mut ts = lock(&node_a).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    for _ in 0..3 {
        ts += 10;
        let blk = mine_on(&node_a, &miner_addr, Some(ts), None, None);
        assert!(lock(&node_a).add_block(blk).0);
    }
    let p2p_a10 = P2PNode::new(Arc::clone(&node_a), "127.0.0.1", 19453, vec![]);
    let mut p2p_b10 = P2PNode::new(
        Arc::clone(&node_b),
        "127.0.0.1",
        19454,
        vec!["127.0.0.1:19453".to_string()],
    );
    p2p_a10.start().expect("p2p A10 start");
    p2p_b10.start().expect("p2p B10 start");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && p2p_b10.peer_count() < 1 {
        std::thread::sleep(Duration::from_millis(200));
    }
    ck.check("P2P deep-fork: A and B peered", p2p_b10.peer_count() >= 1);
    // Peering is not syncing: wait for B to actually reach height 3
    // before asserting the synced state (same pattern as §9 — without
    // this the check races the block transfer and the fork below indexes
    // blocks[1] on a chain that only has genesis).
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && lock(&node_b).height() < 3 {
        std::thread::sleep(Duration::from_millis(200));
    }
    let (ha3, hb3, tip_a3, tip_b3) = {
        let ha = lock(&node_a).height();
        let hb = lock(&node_b).height();
        let ta = lock(&node_a).tip_hash();
        let tb = lock(&node_b).tip_hash();
        (ha, hb, ta, tb)
    };
    ck.check(
        "P2P deep-fork: still synced at height 3 before fork",
        ha3 == 3 && hb3 == 3 && tip_a3 == tip_b3,
    );

    // Disconnect B, then fork B from the DEEP ancestor at height 1.
    p2p_b10.stop();
    let fork10 = new_chain();
    let blk1 = lock(&node_b).blocks[1].clone();
    assert!(lock(&fork10).add_block(blk1).0);
    let (_fpk, _fsk, fork10_addr) = keys();
    let mut ts = lock(&fork10).blocks.last().unwrap()["timestamp"]
        .as_u64()
        .unwrap();
    let mut fork10_blocks = Vec::new();
    for _ in 0..4 {
        ts += 10;
        let blk = mine_on(&fork10, &fork10_addr, Some(ts), None, None);
        assert!(lock(&fork10).add_block(blk.clone()).0);
        fork10_blocks.push(blk);
    }
    let mut candidate10: Vec<Value> = lock(&node_b).blocks[..2].to_vec();
    candidate10.extend(fork10_blocks.iter().cloned());
    let (ok, err) = lock(&node_b).reorg_to_chain(candidate10);
    ck.check("P2P deep-fork: B reorgs to its own 6-block fork", ok);
    if !ok {
        println!("  [INFO] reorg err: {err:?}");
    }
    ck.check("P2P deep-fork: B height 5 on the fork", lock(&node_b).height() == 5);

    // Restart B's P2P on a FRESH port (19455, not the original 19454):
    // stop() closes the old listener, but its accept loop can still be
    // inside a 1 s accept() timeout, so the old socket is still
    // LISTENing and an immediate rebind of 19454 fails EADDRINUSE
    // (SO_REUSEADDR does not override an active listener). A fresh port
    // avoids that race entirely. Reconnect to A on 19453.
    p2p_b10 = P2PNode::new(
        Arc::clone(&node_b),
        "127.0.0.1",
        19455,
        vec!["127.0.0.1:19453".to_string()],
    );
    p2p_b10.start().expect("p2p B10 restart");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let adopted = {
            let ha = lock(&node_a).height();
            let ta = lock(&node_a).tip_hash();
            let tb = lock(&node_b).tip_hash();
            ha == 5 && ta == tb
        };
        if adopted {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    ck.check(
        "P2P deep-fork: A adopts the fork (height 5)",
        lock(&node_a).height() == 5,
    );
    let (tip_a5, tip_b5) = {
        let a = lock(&node_a).tip_hash();
        let b = lock(&node_b).tip_hash();
        (a, b)
    };
    ck.check("P2P deep-fork: A tip matches B tip", tip_a5 == tip_b5);
    ck.check(
        "P2P deep-fork: original miner keeps only height-1's 50 EPOCH",
        lock(&node_a).get_balance(&miner_addr) == 5_000_000_000,
    );
    ck.check(
        "P2P deep-fork: fork miner has 4x50 EPOCH",
        lock(&node_a).get_balance(&fork10_addr) == 20_000_000_000,
    );
    let (bal_a_orph, bal_b_orph) = {
        let a = lock(&node_a).get_balance(&miner_addr);
        let b = lock(&node_b).get_balance(&miner_addr);
        (a, b)
    };
    ck.check(
        "P2P deep-fork: orphaned A blocks' rewards are gone",
        bal_a_orph == 5_000_000_000 && bal_b_orph == 5_000_000_000,
    );
    p2p_a10.stop();
    p2p_b10.stop();
    ck.finish("section 10 deep-fork P2P reorg");
}
