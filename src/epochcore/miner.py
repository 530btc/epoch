"""EPOCH miner (implementation.md sections 4-6).

Mining loop: take a block template, build the coinbase transaction,
compute the merkle root, iterate the nonce through the AI-model PoW
puzzle (see :mod:`epochcore.model`) until the digest is below target,
then return the block. ``mine_forever`` drives this against a node over
HTTP JSON-RPC (``getblocktemplate`` / ``submitblock``).

CPU-only. The puzzle is one tiny quantized forward pass per nonce, so
threads share the GIL and do not speed up pure-Python mining much;
multiprocessing / GPU execution is future work (the model is
GPU-friendly by construction: fixed-size int8 matmuls).

Merkle-root note: the canonical home of the merkle rule is
``epochcore.types`` (module layout, implementation.md section 6). This
module DEFERS to it when importable (``from epochcore.types import
compute_txid, merkle_root``) and otherwise falls back to local
implementations of the exact same rule, verified byte-identical
against ``types.py`` by the self-test below. The rule (section 4):
binary tree over txids, duplicate the last node if a level is odd,
single tx -> its txid, pair hashing over the raw 32-byte txid values
(``bytes.fromhex``), NOT over their hex ASCII. Do NOT change one side
without changing the other.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import urllib.error
import urllib.request

from epochcore.model import check_pow, derive_model, epoch_seed, puzzle_digest

# Block reward, testnet: 50 EPOCH = 5_000_000_000 uEPOCH (1 EPOCH = 10^8).
# Used only when the template carries no explicit coinbase_value.
COINBASE_REWARD_DEFAULT = 5_000_000_000

# Testnet difficulty window (implementation.md section 3). Used ONLY as a
# fallback for the epoch number when a template carries no model seed;
# the node MUST put the real seed in the template (see _model_for_template).
TESTNET_DIFF_WINDOW = 20

_MAX_NONCE = (1 << 64) - 1


# --------------------------------------------------------------------------
# Canonical hashing / txid / merkle root (mirrors implementation.md sec. 4)
# --------------------------------------------------------------------------

def _canonical_bytes(obj) -> bytes:
    """Canonical serialization: json.dumps(sort_keys, compact separators)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _txid_local(tx: dict) -> str:
    """Fallback txid (used only if epochcore.types is unavailable).

    txid = sha256(canonical JSON of {inputs:[{txid,vout}...], outputs}).
    pubkey/sig are stripped from inputs. Byte-identical to
    ``epochcore.types.compute_txid`` (verified in _self_test) --
    including its coinbase rule: a coinbase carrying a "message" has
    the message in the preimage (see types.compute_txid; coinbase
    uniqueness fix, 2026-12-08).
    """
    preimage = {
        "inputs": [
            {"txid": inp["txid"], "vout": inp["vout"]}
            for inp in tx.get("inputs", [])
        ],
        "outputs": tx.get("outputs", []),
    }
    if not tx.get("inputs") and isinstance(tx.get("message"), str):
        preimage["message"] = tx["message"]
    return hashlib.sha256(_canonical_bytes(preimage)).hexdigest()


def _merkle_root_local(txids: list) -> str:
    """Fallback merkle root (used only if epochcore.types is unavailable).

    Binary tree over txid hex strings; pair hashing over raw 32-byte
    txid values; duplicate the last node when a level is odd; single
    tx -> its txid; empty list -> sha256(b""). Byte-identical to
    ``epochcore.types.merkle_root`` (verified in _self_test).
    """
    if not txids:
        return hashlib.sha256(b"").hexdigest()
    level = [t.lower() for t in txids]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(hashlib.sha256(
                bytes.fromhex(left) + bytes.fromhex(right)).hexdigest())
        level = nxt
    return level[0]


try:  # Canonical implementations live in epochcore.types; defer to them.
    from epochcore.types import compute_txid as txid
    from epochcore.types import merkle_root as merkle_root
    _TYPES_BACKEND = "epochcore.types"
except ImportError:  # pragma: no cover - types.py exists in the repo
    txid = _txid_local
    merkle_root = _merkle_root_local
    _TYPES_BACKEND = "local fallback"


def canonical_json(obj) -> bytes:
    """Canonical serialization (kept for callers; types.py has the same)."""
    return _canonical_bytes(obj)


def build_coinbase(address: str, amount: int, message: str | None = None) -> dict:
    """Coinbase tx (implementation.md sec. 4): inputs [], one output.

    ``amount`` is the block reward + fees of the block's other txs, in
    uEPOCH. No signature. ``message`` (coinbase only) is part of the
    txid when present (see epochcore.types.compute_txid): miners pass
    ``message=f"height={height}"`` so coinbases paying the same address
    the same amount in different blocks still have distinct txids --
    without it the UTXO set (keyed by (txid, vout)) would conflate
    them and mined coins would vanish (measured 2026-12-08).
    """
    tx = {"inputs": [], "outputs": [{"address": address, "amount": int(amount)}]}
    if message is not None:
        tx["message"] = message
    return tx


def _target_limit(target_bits: int) -> int:
    """Integer target: valid iff int(digest, 16) < this value."""
    if target_bits <= 0:
        return 1 << 256
    if target_bits >= 256:
        return 1
    return 1 << (256 - target_bits)


# --------------------------------------------------------------------------
# Mining
# --------------------------------------------------------------------------

def mine_block(template: dict, model, address: str, stop_event=None,
               start_nonce: int = 0, nonce_step: int = 1):
    """Mine one block from ``template``; return the block dict or None.

    Template fields (as returned by the node's ``getblocktemplate``):
      height (int), prev_hash (64-hex), timestamp (int, unix),
      target_bits (int), txs (list of non-coinbase tx dicts, optional),
      coinbase_value (int uEPOCH, optional; defaults to 50 EPOCH).
    The coinbase pays ``coinbase_value`` to ``address``. Its message
    is ``height=<height>`` so its txid is unique per block (see
    build_coinbase / epochcore.types.compute_txid). Nonces are
    tried as ``start_nonce, start_nonce + nonce_step, ...`` so parallel
    workers can partition the space. Returns None if ``stop_event`` is
    set or the 64-bit nonce space is exhausted. The returned block is
    exactly the section-4 block dict (header fields + ``txs`` with the
    coinbase first) and passes :func:`epochcore.model.check_pow`.
    """
    height = int(template["height"])
    prev_hash = template["prev_hash"]
    timestamp = int(template["timestamp"])
    target_bits = int(template["target_bits"])
    coinbase_value = int(template.get(
        "coinbase_value", template.get("reward", COINBASE_REWARD_DEFAULT)))
    txs = list(template.get("txs", []))

    coinbase = build_coinbase(address, coinbase_value, message=f"height={height}")
    all_txs = [coinbase] + txs
    root = merkle_root([txid(t) for t in all_txs])
    limit = _target_limit(target_bits)

    nonce = int(start_nonce)
    while nonce <= _MAX_NONCE:
        if stop_event is not None and stop_event.is_set():
            return None
        digest = puzzle_digest(prev_hash, root, timestamp, nonce, model)
        if int(digest, 16) < limit:
            return {
                "height": height,
                "prev_hash": prev_hash,
                "timestamp": timestamp,
                "merkle_root": root,
                "nonce": nonce,
                "target_bits": target_bits,
                "txs": all_txs,
            }
        nonce += int(nonce_step)
    return None


def _mine_with_threads(template: dict, model, address: str, threads: int,
                       stop_event=None):
    """Mine with ``threads`` workers partitioning the nonce space by stride.

    Thread 0 tries nonces 0, N, 2N, ...; thread 1 tries 1, N+1, ... etc.
    The first valid block found wins. (Pure-Python threads share the
    GIL, so this is mainly a correctness scaffold; real parallelism
    wants multiprocessing or a GPU port.)
    """
    if threads <= 1:
        return mine_block(template, model, address, stop_event=stop_event)
    stop = threading.Event()
    result: dict = {}

    def worker(start: int) -> None:
        block = mine_block(template, model, address, stop_event=stop,
                           start_nonce=start, nonce_step=threads)
        if block is not None:
            result.setdefault("block", block)
            stop.set()

    workers = [
        threading.Thread(target=worker, args=(i,), daemon=True)
        for i in range(threads)
    ]
    for w in workers:
        w.start()
    while any(w.is_alive() for w in workers):
        if stop_event is not None and stop_event.is_set():
            stop.set()
            break
        for w in workers:
            w.join(timeout=0.2)
    for w in workers:
        w.join(timeout=1)
    return result.get("block")


# --------------------------------------------------------------------------
# JSON-RPC driver
# --------------------------------------------------------------------------

def _rpc_call(rpc_url: str, method: str, params=None, timeout: float = 10.0):
    """One HTTP JSON-RPC call; returns the ``result`` field or raises."""
    payload = {"jsonrpc": "2.0", "id": 1, "method": method,
               "params": params if params is not None else []}
    req = urllib.request.Request(
        rpc_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise ConnectionError(f"RPC {method} to {rpc_url} failed: {exc}") from exc
    if data.get("error") is not None:
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data.get("result")


def _model_for_template(template: dict):
    """Derive the epoch model for a template.

    Preferred: the template carries the model seed hex in ``model_seed``
    (or ``seed``) -- the node knows the previous epoch's last block hash
    and must supply it. Fallback (only correct for the first block of
    epoch 0, where the tip hash IS the genesis hash): derive the seed
    from the template's ``prev_hash`` via :func:`epoch_seed`. The
    fallback is deliberately loud about being a fallback.
    """
    seed_hex = template.get("model_seed") or template.get("seed")
    if seed_hex:
        return derive_model(bytes.fromhex(seed_hex))
    print("[miner] WARNING: template has no model_seed; deriving seed "
          "from prev_hash (correct only for the first block of epoch 0). "
          "The node should supply model_seed in getblocktemplate.",
          flush=True)
    epoch = int(template["height"]) // TESTNET_DIFF_WINDOW
    return derive_model(epoch_seed(bytes.fromhex(template["prev_hash"]), epoch))


def mine_forever(rpc_url: str, address: str, threads: int = 1):
    """Loop forever: getblocktemplate -> mine -> submitblock -> repeat.

    Polls for a new template (new height/prev_hash); RPC failures are
    retried after 5 s. Runs until the process is killed (KeyboardInterrupt
    propagates). Prints one line per mined/submitted block.
    """
    print(f"[miner] mining to {address} via {rpc_url} "
          f"(threads={threads})", flush=True)
    last_key = None
    while True:
        try:
            template = _rpc_call(rpc_url, "getblocktemplate")
        except Exception as exc:  # noqa: BLE001 - retry loop, keep mining
            print(f"[miner] getblocktemplate failed: {exc}; retry in 5s",
                  flush=True)
            time.sleep(5)
            continue
        if not isinstance(template, dict) or "prev_hash" not in template:
            print(f"[miner] bad template from node: {template!r}; retry in 5s",
                  flush=True)
            time.sleep(5)
            continue
        key = (template.get("height"), template.get("prev_hash"))
        if key == last_key:
            time.sleep(1)
            continue
        last_key = key
        model = _model_for_template(template)
        t0 = time.time()
        block = _mine_with_threads(template, model, address, threads)
        if block is None:
            continue
        dt = time.time() - t0
        print(f"[miner] mined height {block['height']} nonce {block['nonce']} "
              f"in {dt:.2f}s; submitting...", flush=True)
        try:
            result = _rpc_call(rpc_url, "submitblock", [block])
            print(f"[miner] submitblock height {block['height']}: {result}",
                  flush=True)
        except Exception as exc:  # noqa: BLE001 - log and keep mining
            print(f"[miner] submitblock failed: {exc}", flush=True)


def _self_test() -> bool:
    """Runnable self-test: ``PYTHONPATH=src python -m epochcore.miner``.

    Mines a mock template at 12 target bits single-threaded and verifies
    the result independently with check_pow.
    """
    import hashlib as _hashlib

    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
        ok = ok and cond

    # merkle_root: single tx -> its txid; odd levels duplicate the last.
    ids = ["%064x" % i for i in range(1, 4)]
    check("merkle single tx is its txid", merkle_root([ids[0]]) == ids[0])
    expect_pair = _hashlib.sha256(
        bytes.fromhex(ids[0]) + bytes.fromhex(ids[1])).hexdigest()
    check("merkle two txs", merkle_root(ids[:2]) == expect_pair)
    expect_odd = _hashlib.sha256(
        bytes.fromhex(expect_pair) + bytes.fromhex(
            _hashlib.sha256(bytes.fromhex(ids[2]) + bytes.fromhex(ids[2])
                            ).hexdigest())).hexdigest()
    check("merkle three txs duplicates last", merkle_root(ids) == expect_odd)
    check("merkle empty is sha256(b'')",
          merkle_root([]) == _hashlib.sha256(b"").hexdigest())
    # Local fallback must agree byte-for-byte with epochcore.types.
    try:
        from epochcore.types import compute_txid as _ct, merkle_root as _mr
        _sample_tx = {"inputs": [{"txid": "cd" * 32, "vout": 2,
                                  "pubkey": "00", "sig": "ff"}],
                      "outputs": [{"address": "ep1x", "amount": 7}]}
        check("local txid agrees with types.compute_txid",
              _txid_local(_sample_tx) == _ct(_sample_tx))
        check("local merkle agrees with types.merkle_root",
              _merkle_root_local(ids) == _mr(ids)
              and _merkle_root_local([]) == _mr([]))
        check("miner uses epochcore.types backend",
              _TYPES_BACKEND == "epochcore.types")
    except ImportError:
        check("types.py unavailable; local fallback in use",
              _TYPES_BACKEND == "local fallback")

    # txid strips pubkey/sig from the preimage.
    tx = {"inputs": [{"txid": "ab" * 32, "vout": 0, "pubkey": "00",
                      "sig": "ff"}],
          "outputs": [{"address": "ep1test", "amount": 5}]}
    tx_nosig = {"inputs": [{"txid": "ab" * 32, "vout": 0}],
                "outputs": [{"address": "ep1test", "amount": 5}]}
    check("txid ignores pubkey/sig", txid(tx) == txid(tx_nosig))

    # Mine a mock template at 12 bits.
    seed = _hashlib.sha256(b"epoch-0-genesis").digest()
    from epochcore.model import derive_model  # local import: self-test only
    model = derive_model(seed)
    template = {
        "height": 1,
        "prev_hash": "00" * 32,
        "timestamp": 1796000000,
        "target_bits": 12,
        "txs": [],
        "coinbase_value": 5_000_000_000,
    }
    t0 = time.time()
    block = mine_block(template, model, "ep1testmineraddress")
    dt = time.time() - t0
    check("mine_block finds a block", block is not None)
    if block is not None:
        check("mined block passes check_pow", check_pow(block, model))
        check("coinbase pays miner",
              block["txs"][0]["outputs"] == [
                  {"address": "ep1testmineraddress", "amount": 5_000_000_000}])
        check("coinbase has no inputs", block["txs"][0]["inputs"] == [])
        check("merkle root is coinbase txid",
              block["merkle_root"] == txid(block["txs"][0]))
        tampered = dict(block, nonce=block["nonce"] + 1)
        check("tampered nonce fails check_pow", not check_pow(tampered, model))
        print(f"  [INFO] mined 12-bit block in {dt:.2f}s "
              f"(nonce={block['nonce']})")
        check("12-bit mining under 30s", dt < 30)
    print("miner self-test:", "ALL PASS" if ok else "FAILURES PRESENT")
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if _self_test() else 1)
