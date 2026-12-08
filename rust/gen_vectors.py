#!/usr/bin/env python3
"""Generate cross-check vectors for the Rust port (M1).

Writes ~/workspace/epoch/rust/vectors.json with deterministic outputs
from the Python reference implementation:
  - model: weights + forward outputs + puzzle digests for fixed seeds/inputs
  - crypto: a fixed keypair + address + a Python signature (verify-only;
    ML-DSA signing is randomized, so sign-compat is checked by
    cross-verification in both directions, not by a fixed sig)
  - types: txid / merkle / block-hash vectors, incl. the genesis hash
  - chain: expected replay outcomes for the recorded .testnet-* chains

Run with the project venv: ~/workspace/epoch/.venv/bin/python
~/workspace/epoch/rust/gen_vectors.py
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from epochcore import crypto, params
from epochcore.model import derive_model, model_forward, puzzle_digest, check_pow, epoch_seed
from epochcore.types import compute_txid, merkle_root, block_hash, make_coinbase, make_block
from epochcore.chain import make_genesis_block, block_reward

ROOT = os.path.dirname(os.path.abspath(__file__))
V = {}

# ---- model vectors -------------------------------------------------------
seed_a = hashlib.sha256(b"epoch-0-genesis").digest()
seed_b = hashlib.sha256(b"epoch-1").digest()
m_a = derive_model(seed_a)
m_b = derive_model(seed_b)
V["model"] = {
    "seed_a_hex": seed_a.hex(),
    "seed_b_hex": seed_b.hex(),
    "W1_row0_first4": list(m_a.W1[0][:4]),
    "b1": list(m_a.b1),
    "W2_row0_first4": list(m_a.W2[0][:4]),
    "b2": list(m_a.b2),
    "W1_b_differs": list(m_b.W1[0][:4]),
    "forward_range16_hex": model_forward(m_a, bytes(range(16))).hex(),
    "forward_ff16_hex": model_forward(m_a, bytes([255] * 16)).hex(),
    "forward_zero16_hex": model_forward(m_a, bytes(16)).hex(),
    "forward_b_range16_hex": model_forward(m_b, bytes(range(16))).hex(),
    "puzzle_digest_nonce0": puzzle_digest("00" * 32, "11" * 32, 1796000000, 0, m_a),
    "puzzle_digest_nonce1": puzzle_digest("00" * 32, "11" * 32, 1796000000, 1, m_a),
    "epoch_seed_zero32": epoch_seed(b"\x00" * 32, 0).hex(),
    "check_pow_bits0": check_pow(
        {"prev_hash": "00" * 32, "merkle_root": "11" * 32,
         "timestamp": 1796000000, "nonce": 0, "target_bits": 0}, m_a),
    "check_pow_bits256": check_pow(
        {"prev_hash": "00" * 32, "merkle_root": "11" * 32,
         "timestamp": 1796000000, "nonce": 0, "target_bits": 256}, m_a),
}

# ---- crypto vectors ------------------------------------------------------
pk, sk = crypto.generate_keypair()
msg = b"epoch rust cross-check message"
sig = crypto.sign(sk, msg)
V["crypto"] = {
    "pubkey_hex": pk.hex(),
    "seckey_hex": sk.hex(),
    "address": crypto.address_from_pubkey(pk),
    "message_hex": msg.hex(),
    "signature_hex": sig.hex(),
    "verify_ok": crypto.verify(pk, msg, sig),
    "verify_tampered_msg": crypto.verify(pk, b"epoch rust cross-check messagf", sig),
    "verify_tampered_sig": crypto.verify(pk, msg, sig[:-1] + bytes([sig[-1] ^ 1])),
    "genesis_address": params.GENESIS_ADDRESS,
    "genesis_pubkey_is_1952_zero_bytes": len(params.GENESIS_PUBKEY) == 1952
    and params.GENESIS_PUBKEY == bytes(1952),
}

# ---- types vectors -------------------------------------------------------
sample_tx = {"inputs": [{"txid": "ab" * 32, "vout": 0, "pubkey": "00", "sig": "ff"}],
             "outputs": [{"address": "ep1test", "amount": 5}]}
sample_tx_nosig = {"inputs": [{"txid": "ab" * 32, "vout": 0}],
                   "outputs": [{"address": "ep1test", "amount": 5}]}
cb1 = make_coinbase("ep1testmineraddress", 5_000_000_000, message="height=1")
cb1_nosig = make_coinbase("ep1testmineraddress", 5_000_000_000)
ids = ["%064x" % i for i in range(1, 4)]
genesis = make_genesis_block(params.TESTNET)
V["types"] = {
    "txid_sample": compute_txid(sample_tx),
    "txid_sample_nosig_equal": compute_txid(sample_tx) == compute_txid(sample_tx_nosig),
    "txid_coinbase_height1": compute_txid(cb1),
    "txid_coinbase_no_message": compute_txid(cb1_nosig),
    "txid_coinbase_message_matters": compute_txid(cb1) != compute_txid(cb1_nosig),
    "merkle_1": merkle_root([ids[0]]),
    "merkle_2": merkle_root(ids[:2]),
    "merkle_3": merkle_root(ids),
    "merkle_0": merkle_root([]),
    "genesis_hash": block_hash(genesis),
    "genesis_hash_expected": "b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8",
    "genesis_coinbase_txid": compute_txid(genesis["txs"][0]),
    "reward_h0": block_reward(params.TESTNET, 0),
    "reward_h99": block_reward(params.TESTNET, 99),
    "reward_h100": block_reward(params.TESTNET, 100),
    "reward_h200": block_reward(params.TESTNET, 200),
    "reward_h3300": block_reward(params.TESTNET, 3300),
}

# ---- chain replay expectations -------------------------------------------
V["chain_replay"] = {
    "testnet_m1": {
        "file": ".testnet-m1/node/blocks.jsonl",
        "blocks": 9207,
        "genesis_hash": "b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8",
        "miner_address": "ep1oqwgal5hhvvdsvctqbnhhcxxnci7jpor",
        "miner_balance_uepoch": 994999998900,
    },
    "testnet_xnode": {
        "file": ".testnet-xnode/nodeA/blocks.jsonl",
        "blocks": 2529,
        "wallet1_address": "ep1vmupxyg4yi3x5ffmoufo7azrmmvvj4kp",
        "wallet1_balance_uepoch": 994399973821,
        "wallet2_address": "ep1i3m4qomvkib35oacxs3z3j2c2zsiznho",
        "wallet2_balance_uepoch": 600000000,
        "spend_leg1_block": 60,
        "spend_leg2_block": 1977,
    },
}

# Real-block puzzle vectors: take blocks 1, 100, 101 from .testnet-m1 and
# record their header fields + the Python-computed puzzle digest.
# NOTE: the model rotates every DIFF_WINDOW (20) blocks, so each block
# needs its own epoch's model: epoch = height // 20, seed input = genesis
# hash (epoch 0) or hash of the last block of the previous epoch.
m1_path = os.path.join(ROOT, "..", ".testnet-m1", "node", "blocks.jsonl")
all_blocks = []
with open(m1_path) as f:
    for line in f:
        all_blocks.append(json.loads(line))
by_height = {b["height"]: b for b in all_blocks}
genesis_hash_bytes = bytes.fromhex(V["types"]["genesis_hash"])


def model_for_height(height):
    epoch = height // 20
    if epoch == 0:
        seed_input = genesis_hash_bytes
    else:
        seed_input = bytes.fromhex(block_hash(by_height[epoch * 20 - 1]))
    return derive_model(epoch_seed(seed_input, epoch))


real = []
for h in (1, 100, 101):
    b = by_height[h]
    model_h = model_for_height(h)
    real.append({
        "height": h,
        "epoch": h // 20,
        "prev_hash": b["prev_hash"],
        "merkle_root": b["merkle_root"],
        "timestamp": b["timestamp"],
        "nonce": b["nonce"],
        "target_bits": b["target_bits"],
        "block_hash": block_hash(b),
        "puzzle_digest": puzzle_digest(b["prev_hash"], b["merkle_root"],
                                       b["timestamp"], b["nonce"], model_h),
        "check_pow": check_pow(b, model_h),
        "coinbase_amount": b["txs"][0]["outputs"][0]["amount"],
        "coinbase_txid": compute_txid(b["txs"][0]),
    })
V["real_blocks_m1"] = real

out_path = os.path.join(ROOT, "vectors.json")
with open(out_path, "w") as f:
    json.dump(V, f, indent=2, sort_keys=True)
print(f"wrote {out_path}")
print("genesis hash match:", V["types"]["genesis_hash"] == V["types"]["genesis_hash_expected"])
print("model forward range16:", V["model"]["forward_range16_hex"])
print("real block digests:", [r["puzzle_digest"][:16] for r in real])
print("real block check_pow:", [r["check_pow"] for r in real])
