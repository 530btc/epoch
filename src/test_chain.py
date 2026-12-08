"""Self-test for epochcore chain / net / rpc (testnet).

Run:  PYTHONPATH=src ~/workspace/epoch/.venv/bin/python src/test_chain.py
Uses the REAL epochcore.crypto / epochcore.model / epochcore.miner
modules (no stubs -- they have landed in the repo). Covers:
  genesis, valid block + spend, invalid blocks (bad PoW, bad reward,
  bad sig, double-spend), difficulty adjustment (unit + live),
  halving (50 -> 25 at height 100), reorg to a longer valid chain,
  persistence/replay, RPC methods, P2P sync between two nodes, and a
  deep-fork P2P reorg (fork diverging below the tip, over the wire).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))

from epochcore import crypto, miner as miner_mod, params
from epochcore.chain import ChainState, compute_next_bits, rounded_log2_ratio
from epochcore.model import check_pow
from epochcore.net import P2PNode
from epochcore.params import GENESIS_ADDRESS, block_reward
from epochcore.rpc import RPCServer
from epochcore.types import address_from_pubkey, block_hash, compute_txid, make_block

P = params.TESTNET
CHECKS = []


def check(name, cond, extra=""):
    CHECKS.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {extra}" if extra and not cond else ""))


def mine_on(chain, address, timestamp=None, txs=None, coinbase_value=None):
    """Mine the next block on ``chain`` with controlled timestamp."""
    height = len(chain.blocks)
    tpl = {
        "height": height,
        "prev_hash": chain.tip_hash,
        "timestamp": timestamp if timestamp is not None else chain.tip["timestamp"] + 10,
        "target_bits": chain.next_target_bits(height),
        "txs": list(txs or []),
        "coinbase_value": coinbase_value if coinbase_value is not None
        else block_reward(P, height) + sum(
            _fee(chain, tx) for tx in (txs or [])),
    }
    model = chain.model_for_height(height)
    block = miner_mod.mine_block(tpl, model, address)
    assert block is not None, f"miner failed at height {height}"
    return block


def _fee(chain, tx):
    total_in = sum(chain.utxo[(i["txid"], i["vout"])]["amount"] for i in tx["inputs"])
    return total_in - sum(o["amount"] for o in tx["outputs"])


def signed_spend(chain, sk, pk, utxo_key, to_address, amount):
    """Build a signed tx spending utxo_key (txid, vout)."""
    txid, vout = utxo_key
    value = chain.utxo[utxo_key]["amount"]
    change = value - amount
    outputs = [{"address": to_address, "amount": amount}]
    if change > 0:
        outputs.append({"address": address_from_pubkey(pk), "amount": change})
    tx = {"inputs": [{"txid": txid, "vout": vout,
                      "pubkey": pk.hex(), "sig": ""}],
          "outputs": outputs}
    txid_new = compute_txid(tx)
    sig = crypto.sign(sk, bytes.fromhex(txid_new))
    tx["inputs"][0]["sig"] = sig.hex()
    return tx


def main():
    print("epochcore chain self-test (real crypto/model/miner)")
    miner_pk, miner_sk = crypto.generate_keypair()
    miner_addr = crypto.address_from_pubkey(miner_pk)
    other_pk, other_sk = crypto.generate_keypair()
    other_addr = crypto.address_from_pubkey(other_pk)

    # ---- 1. genesis ------------------------------------------------
    c = ChainState(P, datadir=None)
    check("genesis height is 0", c.height == 0)
    check("genesis balance is 50 EPOCH", c.get_balance(GENESIS_ADDRESS) == 5_000_000_000)
    check("genesis validates", c.validate_block(c.blocks[0])[0])
    check("reward @0 = 50 EPOCH", block_reward(P, 0) == 5_000_000_000)
    check("reward @99 = 50 EPOCH", block_reward(P, 99) == 5_000_000_000)
    check("reward @100 = 25 EPOCH", block_reward(P, 100) == 2_500_000_000)
    check("reward @200 = 12.5 EPOCH", block_reward(P, 200) == 1_250_000_000)
    check("reward @33 halvings = 0", block_reward(P, 33 * 100) == 0)

    # ---- 2. valid block appends, UTXO updates ----------------------
    b1 = mine_on(c, miner_addr)
    ok, err = c.add_block(b1)
    check("valid block 1 appends", ok, err or "")
    check("miner balance after block 1", c.get_balance(miner_addr) == 5_000_000_000)
    cb_txid = compute_txid(b1["txs"][0])
    spend = signed_spend(c, miner_sk, miner_pk, (cb_txid, 0), other_addr, 1_000_000_000)
    ok, err, _ = c.add_to_mempool(spend)
    check("spend tx enters mempool", ok, err or "")
    tpl = c.getblocktemplate(miner_addr)
    check("template includes mempool tx", len(tpl["txs"]) == 1)
    check("template carries model_seed", len(tpl.get("model_seed", "")) == 64)
    check("template model_seed matches chain",
          tpl["model_seed"] == c.model_seed_for_height(tpl["height"]))
    b2 = mine_on(c, miner_addr, txs=[spend])
    ok, err = c.add_block(b2)
    check("valid block 2 (with spend) appends", ok, err or "")
    check("recipient got 10 EPOCH", c.get_balance(other_addr) == 1_000_000_000)
    check("miner kept 40 + 50 EPOCH", c.get_balance(miner_addr) == 9_000_000_000)
    check("coinbase txids are unique per block (height message)",
          compute_txid(b1["txs"][0]) != compute_txid(b2["txs"][0]))
    check("mempool drained by block", len(c.mempool) == 0)

    # ---- 3. invalid blocks rejected, tip unchanged -----------------
    tip_before = c.tip_hash
    h_before = c.height

    def expect_reject(name, block):
        ok, err = c.add_block(block)
        check(f"reject: {name}", not ok, f"accepted! err={err}")
        check(f"tip unchanged after {name}", c.tip_hash == tip_before and c.height == h_before)

    # 3a. bad PoW: take a validly mined block, walk nonce until PoW fails.
    good = mine_on(c, miner_addr)
    bad = dict(good)
    nonce = good["nonce"] + 1
    model = c.model_for_height(good["height"])
    while check_pow(dict(good, nonce=nonce), model):
        nonce += 1
    bad["nonce"] = nonce
    expect_reject("bad PoW", bad)
    # 3b. bad reward: coinbase pays reward+1 (mined validly, so PoW passes).
    bad_cb = mine_on(c, miner_addr, coinbase_value=block_reward(P, c.height + 1) + 1)
    expect_reject("bad coinbase reward", bad_cb)
    # 3c. bad sig: spend with a tampered signature.
    cb2_txid = compute_txid(b2["txs"][0])
    bad_spend = signed_spend(c, miner_sk, miner_pk, (cb2_txid, 0), other_addr, 500_000_000)
    sig = bad_spend["inputs"][0]["sig"]
    bad_spend["inputs"][0]["sig"] = sig[:-1] + ("0" if sig[-1] != "0" else "1")
    bad_block = mine_on(c, miner_addr, txs=[bad_spend])
    expect_reject("bad signature", bad_block)
    # 3d. double-spend within one block: two txs, same input.
    spend_a = signed_spend(c, miner_sk, miner_pk, (cb2_txid, 0), other_addr, 100_000_000)
    spend_b = signed_spend(c, miner_sk, miner_pk, (cb2_txid, 0), miner_addr, 100_000_000)
    ds_block = mine_on(c, miner_addr, txs=[spend_a, spend_b])
    expect_reject("double-spend in block", ds_block)
    # 3e. wrong prev_hash / wrong target_bits.
    wrong_prev = mine_on(c, miner_addr)
    wrong_prev["prev_hash"] = "00" * 32
    expect_reject("wrong prev_hash", wrong_prev)
    wrong_bits = mine_on(c, miner_addr)
    wrong_bits["target_bits"] = wrong_bits["target_bits"] + 1
    expect_reject("wrong target_bits", wrong_bits)

    # ---- 4. difficulty ---------------------------------------------
    check("log2(1)=0", rounded_log2_ratio(200, 200) == 0)
    check("log2(2)=1", rounded_log2_ratio(400, 200) == 1)
    check("log2(1/2)=-1", rounded_log2_ratio(100, 200) == -1)
    check("log2(19/200) rounds to -3", rounded_log2_ratio(19, 200) == -3)
    check("log2(1900/200) rounds to 3", rounded_log2_ratio(1900, 200) == 3)
    check("log2(190/200) rounds to 0", rounded_log2_ratio(190, 200) == 0)
    check("log2(1.5) rounds to 1", rounded_log2_ratio(3, 2) == 1)
    check("log2(1.4) rounds to 0", rounded_log2_ratio(7, 5) == 0)

    def synthetic_chain(n, ts_step, bits=12):
        blocks = []
        ts = P.genesis_time
        for h in range(n):
            blocks.append({"height": h, "timestamp": ts, "target_bits": bits})
            ts += ts_step
        return blocks

    fast = synthetic_chain(20, 1)
    check("fast window (19s vs 200s) -> bits 11",
          compute_next_bits(P, fast, 20) == 11)
    slow = synthetic_chain(20, 100)
    check("slow window (1900s vs 200s) -> bits 13",
          compute_next_bits(P, slow, 20) == 13)
    steady = synthetic_chain(20, 10)
    check("steady window (190s vs 200s) -> bits unchanged",
          compute_next_bits(P, steady, 20) == 12)
    check("mid-window height keeps bits",
          compute_next_bits(P, steady, 10) == 12)

    # Live: 20 blocks 1s apart -> bits drop 12 -> 11 at height 20.
    c_fast = ChainState(P, datadir=None)
    ts = c_fast.tip["timestamp"]
    for _ in range(20):
        ts += 1
        blk = mine_on(c_fast, miner_addr, timestamp=ts)
        ok, err = c_fast.add_block(blk)
        assert ok, err
    check("live fast chain: height 20", c_fast.height == 20)
    check("live fast chain: next bits 11", c_fast.next_target_bits() == 11)
    # Live: 20 blocks 100s apart -> bits rise 12 -> 13 at height 20.
    c_slow = ChainState(P, datadir=None)
    ts = c_slow.tip["timestamp"]
    for _ in range(20):
        ts += 100
        blk = mine_on(c_slow, miner_addr, timestamp=ts)
        ok, err = c_slow.add_block(blk)
        assert ok, err
    check("live slow chain: next bits 13", c_slow.next_target_bits() == 13)

    # ---- 5. halving, live ------------------------------------------
    c_half = ChainState(P, datadir=None)
    ts = c_half.tip["timestamp"]
    for _ in range(101):
        ts += 10
        blk = mine_on(c_half, miner_addr, timestamp=ts)
        ok, err = c_half.add_block(blk)
        assert ok, err
    check("halving chain: height 101", c_half.height == 101)
    check("block 100 coinbase is 25 EPOCH",
          c_half.blocks[100]["txs"][0]["outputs"][0]["amount"] == 2_500_000_000)
    check("block 99 coinbase is 50 EPOCH",
          c_half.blocks[99]["txs"][0]["outputs"][0]["amount"] == 5_000_000_000)
    check("miner balance after 101 blocks = 99*50 + 2*25 EPOCH",
          c_half.get_balance(miner_addr) == 99 * 5_000_000_000 + 2 * 2_500_000_000)
    cb_txids = [compute_txid(b["txs"][0]) for b in c_half.blocks]
    check("all 102 coinbase txids unique", len(set(cb_txids)) == 102)
    check("miner has 101 unspent outputs",
          len(c_half.list_unspent(miner_addr)) == 101)

    # ---- 6. reorg ----------------------------------------------------
    main = ChainState(P, datadir=None)
    ts = main.tip["timestamp"]
    for _ in range(5):
        ts += 10
        blk = mine_on(main, miner_addr, timestamp=ts)
        assert main.add_block(blk)[0]
    main_miner_bal = main.get_balance(miner_addr)
    check("main chain height 5", main.height == 5 and main_miner_bal == 25_000_000_000)
    # Fork from height 3, mine 3 blocks (heights 4,5,6) to another address.
    fork = ChainState(P, datadir=None)
    for blk in main.blocks[1:4]:
        assert fork.add_block(blk)[0]
    fork_pk, _ = crypto.generate_keypair()
    fork_addr = crypto.address_from_pubkey(fork_pk)
    ts = fork.tip["timestamp"]
    fork_blocks = []
    for _ in range(3):
        ts += 10
        blk = mine_on(fork, fork_addr, timestamp=ts)
        assert fork.add_block(blk)[0]
        fork_blocks.append(blk)
    candidate = list(main.blocks[:4]) + fork_blocks
    ok, err = main.reorg_to_chain(candidate)
    check("reorg to longer fork succeeds", ok, err or "")
    check("reorg tip is height 6", main.height == 6)
    check("reorg: fork miner has 3x50 EPOCH",
          main.get_balance(fork_addr) == 15_000_000_000)
    check("reorg: old fork blocks' rewards gone",
          main.get_balance(miner_addr) == 3 * 5_000_000_000)
    ok, err = main.reorg_to_chain(list(c_half.blocks[:6]))
    check("reorg rejects shorter chain", not ok)
    bad_candidate = list(main.blocks) + [dict(fork_blocks[-1], height=999)]
    ok, _err = main.reorg_to_chain(bad_candidate)
    check("reorg rejects invalid longer chain", not ok)

    # ---- 7. persistence / replay ------------------------------------
    with tempfile.TemporaryDirectory() as dd:
        persisted = ChainState(P, datadir=dd)
        ts = persisted.tip["timestamp"]
        for _ in range(2):
            ts += 10
            blk = mine_on(persisted, miner_addr, timestamp=ts)
            assert persisted.add_block(blk)[0]
        check("blocks.jsonl written",
              os.path.exists(os.path.join(dd, "blocks.jsonl")))
        reopened = ChainState(P, datadir=dd)
        check("replayed chain height 2", reopened.height == 2)
        check("replayed balances match",
              reopened.get_balance(miner_addr) == persisted.get_balance(miner_addr) == 10_000_000_000)
        check("replayed tip hash matches", reopened.tip_hash == persisted.tip_hash)

    # ---- 8. RPC -------------------------------------------------------
    with tempfile.TemporaryDirectory() as dd:
        rpc_chain = ChainState(P, datadir=dd)
        rpc = RPCServer(rpc_chain, host="127.0.0.1", port=19399)
        rpc.start()
        try:
            def call(method, params=None):
                payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                      "params": params or []}).encode()
                req = urllib.request.Request("http://127.0.0.1:19399",
                                             data=payload,
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read())

            r = call("getblockcount")
            check("RPC getblockcount = 1", r.get("result") == 1)
            r = call("getbestblockhash")
            check("RPC getbestblockhash = tip", r.get("result") == rpc_chain.tip_hash)
            r = call("getblock", [0])
            check("RPC getblock 0", r.get("result", {}).get("height") == 0)
            r = call("getbalance", [GENESIS_ADDRESS])
            check("RPC getbalance genesis", r.get("result") == 5_000_000_000)
            r = call("listunspent", [GENESIS_ADDRESS])
            lu = r.get("result")
            check("RPC listunspent genesis: 1 entry, 50 EPOCH",
                  lu == [{"txid": compute_txid(rpc_chain.blocks[0]["txs"][0]),
                          "vout": 0, "amount": 5_000_000_000,
                          "address": GENESIS_ADDRESS}], str(lu))
            r = call("listunspent", [miner_addr])
            check("RPC listunspent empty address", r.get("result") == [])
            r = call("listunspent")
            check("RPC listunspent without address errors", "error" in r)
            r = call("getblocktemplate", [miner_addr])
            tpl = r.get("result", {})
            check("RPC getblocktemplate height 1", tpl.get("height") == 1)
            check("RPC getblocktemplate model_seed present", len(tpl.get("model_seed", "")) == 64)
            blk = mine_on(rpc_chain, miner_addr)
            r = call("submitblock", [blk])
            check("RPC submitblock accepted", r.get("result", {}).get("accepted") is True)
            r = call("getblockcount")
            check("RPC getblockcount = 2 after submit", r.get("result") == 2)
            r = call("listunspent", [miner_addr])
            lu = r.get("result")
            check("RPC listunspent miner: 1 entry, 50 EPOCH",
                  lu == [{"txid": compute_txid(blk["txs"][0]), "vout": 0,
                          "amount": 5_000_000_000, "address": miner_addr}], str(lu))
            r = call("submitblock", [blk])
            check("RPC submitblock duplicate rejected",
                  r.get("result", {}).get("accepted") is False)
            # sendrawtransaction: valid spend, then an invalid one.
            cb_txid = compute_txid(rpc_chain.blocks[1]["txs"][0])
            spend2 = signed_spend(rpc_chain, miner_sk, miner_pk, (cb_txid, 0),
                                  other_addr, 2_000_000_000)
            r = call("sendrawtransaction", [spend2])
            check("RPC sendrawtransaction returns txid",
                  r.get("result") == compute_txid(spend2), str(r))
            r = call("sendrawtransaction", [spend2])
            check("RPC sendrawtransaction duplicate errors", "error" in r)
            r = call("nosuchmethod")
            check("RPC unknown method errors", "error" in r)
        finally:
            rpc.stop()

    # ---- 9. P2P sync ---------------------------------------------------
    node_a = ChainState(P, datadir=None)
    node_b = ChainState(P, datadir=None)
    ts = node_a.tip["timestamp"]
    for _ in range(3):
        ts += 10
        blk = mine_on(node_a, miner_addr, timestamp=ts)
        assert node_a.add_block(blk)[0]
    p2p_a = P2PNode(node_a, host="127.0.0.1", port=19433)
    p2p_b = P2PNode(node_b, host="127.0.0.1", port=19434, peers=["127.0.0.1:19433"])
    p2p_a.start()
    p2p_b.start()
    try:
        deadline = time.time() + 15
        while time.time() < deadline and node_b.height < 3:
            time.sleep(0.2)
        check("P2P: node B synced to height 3", node_b.height == 3,
              f"height={node_b.height}")
        check("P2P: node B tip matches A", node_b.tip_hash == node_a.tip_hash)
        check("P2P: node B balances match A",
              node_b.get_balance(miner_addr) == node_a.get_balance(miner_addr))
        check("P2P: peers connected", p2p_b.peer_count() >= 1)
    finally:
        p2p_a.stop()
        p2p_b.stop()

    # ---- 10. deep-fork P2P reorg ---------------------------------------
    # Follow-up to implementation.md §9 item (d): the §6 reorg test only
    # covers direct reorg_to_chain and tip divergence. This exercises
    # the P2P _try_assemble forward-extension fix over the wire with a
    # fork diverging BELOW the tip (common ancestor height 1, while
    # both nodes sit at height 3). Blocks arrive tip-first, so the
    # assembly must walk back to the ancestor and then extend forward
    # through stored orphans for the candidate to look longer.
    # node_a / node_b are already synced at height 3 with the same tip
    # from §9. Fresh ports (19453/19454) so this does not clash with
    # §9 or other workers' live runs.
    p2p_a10 = P2PNode(node_a, host="127.0.0.1", port=19453)
    p2p_b10 = P2PNode(node_b, host="127.0.0.1", port=19454,
                      peers=["127.0.0.1:19453"])
    p2p_a10.start()
    p2p_b10.start()
    try:
        deadline = time.time() + 15
        while time.time() < deadline and p2p_b10.peer_count() < 1:
            time.sleep(0.2)
        check("P2P deep-fork: A and B peered", p2p_b10.peer_count() >= 1)
        check("P2P deep-fork: still synced at height 3 before fork",
              node_a.height == 3 and node_b.height == 3
              and node_a.tip_hash == node_b.tip_hash)

        # Disconnect B, then fork B from the DEEP ancestor at height 1.
        p2p_b10.stop()
        fork10 = ChainState(P, datadir=None)
        assert fork10.add_block(node_b.blocks[1])[0]
        fork10_pk, _ = crypto.generate_keypair()
        fork10_addr = crypto.address_from_pubkey(fork10_pk)
        ts = fork10.tip["timestamp"]
        fork10_blocks = []
        for _ in range(4):
            ts += 10
            blk = mine_on(fork10, fork10_addr, timestamp=ts)
            assert fork10.add_block(blk)[0]
            fork10_blocks.append(blk)
        candidate10 = list(node_b.blocks[:2]) + fork10_blocks
        ok, err = node_b.reorg_to_chain(candidate10)
        check("P2P deep-fork: B reorgs to its own 6-block fork", ok, err or "")
        check("P2P deep-fork: B height 5 on the fork", node_b.height == 5)

        # Restart B's P2P on a FRESH port (19455, not the original 19454):
        # stop() closes the old listener, but its accept loop can still
        # be inside a 1 s accept() timeout, so the old socket is still
        # LISTENing and an immediate rebind of 19454 fails EADDRINUSE
        # (SO_REUSEADDR does not override an active listener). A fresh
        # port avoids that race entirely. Reconnect to A on 19453.
        p2p_b10 = P2PNode(node_b, host="127.0.0.1", port=19455,
                          peers=["127.0.0.1:19453"])
        p2p_b10.start()
        deadline = time.time() + 15
        while time.time() < deadline and not (
                node_a.height == 5 and node_a.tip_hash == node_b.tip_hash):
            time.sleep(0.2)
        check("P2P deep-fork: A adopts the fork (height 5)",
              node_a.height == 5, f"height={node_a.height}")
        check("P2P deep-fork: A tip matches B tip",
              node_a.tip_hash == node_b.tip_hash)
        check("P2P deep-fork: original miner keeps only height-1's 50 EPOCH",
              node_a.get_balance(miner_addr) == 5_000_000_000,
              f"balance={node_a.get_balance(miner_addr)}")
        check("P2P deep-fork: fork miner has 4x50 EPOCH",
              node_a.get_balance(fork10_addr) == 20_000_000_000,
              f"balance={node_a.get_balance(fork10_addr)}")
        check("P2P deep-fork: orphaned A blocks' rewards are gone",
              node_a.get_balance(miner_addr) == 5_000_000_000
              and node_b.get_balance(miner_addr) == 5_000_000_000)
    finally:
        p2p_a10.stop()
        p2p_b10.stop()

    failed = [n for n, ok in CHECKS if not ok]
    print(f"\ntest_chain: {len(CHECKS) - len(failed)}/{len(CHECKS)} passed")
    if failed:
        print("FAILED:", failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
