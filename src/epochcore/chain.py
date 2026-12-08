"""ChainState: UTXO set, block/tx validation, reward, difficulty, reorg.

Contract (docs/implementation.md sections 3-4, 6):
  - Money: integer uEPOCH. Reward(h) = 5_000_000_000 >> (h // HALVING_INTERVAL),
    0 once halvings >= 33.
  - Difficulty: target_bits stored in the block. After each DIFF_WINDOW
    blocks: new_bits = old_bits + clamp(round(log2(actual/expected)), -1, +1),
    expected = DIFF_WINDOW * BLOCK_TIME_TARGET, actual = timestamp(last in
    window) - timestamp(first in window), clamped to >= 1. Bits in [1, 40].
    The log2 rounding is done with pure integer arithmetic (no floats).
  - Block validation: header linkage, target_bits, merkle root, coinbase
    amount = reward + fees, every tx valid, PoW via epochcore.model.
  - Tx validation: inputs exist in the UTXO set, UTXO address equals the
    address derived from the input pubkey, ML-DSA verify over the raw
    txid bytes, fee >= 0, no double-spend within a block.
  - Coinbase txid uniqueness: see epochcore.types.compute_txid -- a
    coinbase's "message" is part of its txid, miners set
    message="height=<height>", and validation additionally rejects a
    block whose coinbase (txid, 0) is already unspent (BIP30-style).
    Without this, same-address/same-amount coinbases collide in the
    (txid, vout)-keyed UTXO set and mined coins vanish.
  - Fork choice: longest VALID chain wins (reorg_to_chain).
  - Storage: append blocks to <datadir>/blocks.jsonl; rebuild UTXO by
    replay on startup.

Dependencies on parallel workers (imported defensively so this module
imports cleanly before they land; validation FAILS CLOSED if they are
absent -- a block is never accepted on a missing PoW/signature check):
  - epochcore.crypto: keygen(), sign(sk, msg), verify(pk, msg, sig),
    address_from_pubkey(pubkey_bytes) -> str. verify() may either
    return a bool, return None on success, or raise on bad signature
    (pqcrypto raises InvalidSignatureError); all three are handled.
  - epochcore.model: derive_model(seed), model_forward(model, inp),
    epoch_seed(chain_tip_hash: bytes, epoch: int) -> bytes,
    puzzle_digest(prev_hash, merkle_root, timestamp, nonce, model) -> str,
    check_pow(block_header: dict, model) -> bool.

Decisions where the spec leaves a gap (see also the handoff report):
  - Genesis is exempt from PoW: its model would be derived from its own
    hash (self-referential), so no nonce could satisfy it. Genesis is
    instead fixed byte-for-byte and checked by hash equality.
  - target_bits for a block at height h: if h % DIFF_WINDOW == 0 (h > 0)
    it is recomputed from the window blocks [h-W, h-1]; otherwise it
    equals the previous block's bits.
  - Block timestamps must be >= the previous block's timestamp; no
    wall-clock future bound is enforced (testnet timestamps are
    synthetic in tests).
  - Tx outputs may be any non-negative integer amount; fee = inputs -
    outputs must be >= 0. A tx with a zero-amount output is allowed.
"""

from __future__ import annotations

import json
import os
import time

from . import params as _params
from .params import GENESIS_ADDRESS, GENESIS_MESSAGE, GENESIS_PREV_HASH, block_reward
from .types import (
    address_from_pubkey as _types_address_from_pubkey,
)
from .types import (
    block_hash,
    compute_merkle_root,
    compute_txid,
    is_coinbase,
    make_block,
    make_coinbase,
)

# ---------------------------------------------------------------- optional deps
try:
    from . import crypto as _crypto
except Exception:  # pragma: no cover - crypto worker may not exist yet
    _crypto = None

try:
    from . import model as _model
except Exception:  # pragma: no cover - model worker may not exist yet
    _model = None


def _address_from_pubkey(pubkey_bytes: bytes) -> str:
    if _crypto is not None and hasattr(_crypto, "address_from_pubkey"):
        return _crypto.address_from_pubkey(pubkey_bytes)
    return _types_address_from_pubkey(pubkey_bytes)


def _verify_signature(pubkey_bytes: bytes, msg_bytes: bytes, sig_bytes: bytes) -> bool:
    """ML-DSA verify. Handles verify() returning bool, returning None
    on success, or raising on failure (pqcrypto behaviour)."""
    if _crypto is None or not hasattr(_crypto, "verify"):
        return False
    try:
        result = _crypto.verify(pubkey_bytes, msg_bytes, sig_bytes)
    except Exception:
        return False
    if result is None:
        return True
    return bool(result)


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _is_hex64(s) -> bool:
    return (
        isinstance(s, str)
        and len(s) == 64
        and all(c in "0123456789abcdefABCDEF" for c in s)
    )


# ---------------------------------------------------------------- difficulty (integer only)
def rounded_log2_ratio(actual: int, expected: int) -> int:
    """round(log2(actual / expected)) using pure integer arithmetic.

    Finds q = floor(log2(a/e)), then rounds up iff (a/e)/2**q >= sqrt(2),
    i.e. a**2 >= 2 * (e * 2**q)**2 (all integer, q may be negative).
    """
    if actual <= 0 or expected <= 0:
        raise ValueError("actual and expected must be > 0")
    a, e = int(actual), int(expected)
    # floor(log2(a/e)) via bit lengths, then adjust by direct comparison.
    q = a.bit_length() - e.bit_length()
    # 2**q <= a/e  <=>  a >= e * 2**q (q>=0) or a * 2**(-q) >= e (q<0)
    def _ge(qq: int) -> bool:
        if qq >= 0:
            return a >= (e << qq)
        return (a << (-qq)) >= e

    while not _ge(q):
        q -= 1
    while _ge(q + 1):
        q += 1
    # round: (a/e) / 2**q >= sqrt(2)  <=>  a**2 >= 2 * e**2 * 2**(2q)
    if q >= 0:
        round_up = a * a >= 2 * e * e * (1 << (2 * q))
    else:
        round_up = (a * a) << (-2 * q) >= 2 * e * e
    return q + 1 if round_up else q


def compute_next_bits(p: _params.ChainParams, blocks: list, next_height: int) -> int:
    """target_bits for the block at ``next_height`` given ``blocks``
    (list indexed by height, tip = blocks[next_height - 1])."""
    if next_height == 0:
        return p.initial_bits
    if not blocks or next_height - 1 >= len(blocks):
        raise ValueError("blocks do not reach next_height - 1")
    tip_bits = blocks[next_height - 1]["target_bits"]
    if next_height % p.diff_window != 0:
        return tip_bits
    window = blocks[next_height - p.diff_window: next_height]
    if len(window) != p.diff_window:
        raise ValueError("difficulty window incomplete")
    actual = window[-1]["timestamp"] - window[0]["timestamp"]
    if actual < 1:
        actual = 1
    delta = rounded_log2_ratio(actual, p.expected_window_seconds)
    delta = max(-1, min(1, delta))
    return max(1, min(40, tip_bits + delta))


# ---------------------------------------------------------------- genesis
def make_genesis_block(p: _params.ChainParams) -> dict:
    coinbase = make_coinbase(
        GENESIS_ADDRESS, block_reward(p, 0), message=GENESIS_MESSAGE
    )
    return make_block(
        height=0,
        prev_hash=GENESIS_PREV_HASH,
        timestamp=p.genesis_time,
        txs=[coinbase],
        nonce=0,
        target_bits=p.initial_bits,
    )


# ---------------------------------------------------------------- ChainState
class ChainState:
    """In-memory chain + UTXO set, optionally persisted to <datadir>/blocks.jsonl."""

    def __init__(self, p: _params.ChainParams | None = None, datadir: str | None = None):
        self.params = p or _params.TESTNET
        self.datadir = datadir
        self.blocks: list = []
        self.block_by_hash: dict = {}
        self.utxo: dict = {}  # (txid, vout) -> {"address": str, "amount": int}
        self.mempool: dict = {}  # txid -> tx
        self.default_miner_address: str | None = None
        if datadir:
            os.makedirs(datadir, exist_ok=True)
            path = self._blocks_path()
            if os.path.exists(path) and os.path.getsize(path) > 0:
                self._load_from_file(path)
            else:
                genesis = make_genesis_block(self.params)
                self._apply_genesis(genesis)
                self._append_to_file(genesis)
        else:
            self._apply_genesis(make_genesis_block(self.params))

    # ------------------------------------------------------------ properties
    @property
    def height(self) -> int:
        return len(self.blocks) - 1

    @property
    def tip(self) -> dict | None:
        return self.blocks[-1] if self.blocks else None

    @property
    def tip_hash(self) -> str | None:
        return block_hash(self.tip) if self.tip else None

    def get_block(self, height_or_hash):
        if isinstance(height_or_hash, int):
            if 0 <= height_or_hash < len(self.blocks):
                return self.blocks[height_or_hash]
            return None
        h = self.block_by_hash.get(str(height_or_hash))
        return self.blocks[h] if h is not None else None

    def get_balance(self, address: str) -> int:
        return sum(
            entry["amount"] for entry in self.utxo.values() if entry["address"] == address
        )

    def list_unspent(self, address: str) -> list:
        """UTXOs owned by ``address``: [{"txid", "vout", "amount",
        "address"}], sorted by (txid, vout) for determinism."""
        out = [
            {"txid": txid, "vout": vout, "amount": entry["amount"],
             "address": entry["address"]}
            for (txid, vout), entry in self.utxo.items()
            if entry["address"] == address
        ]
        out.sort(key=lambda u: (u["txid"], u["vout"]))
        return out

    # ------------------------------------------------------------ persistence
    def _blocks_path(self) -> str:
        return os.path.join(self.datadir, "blocks.jsonl")

    def _append_to_file(self, block: dict) -> None:
        if not self.datadir:
            return
        with open(self._blocks_path(), "a", encoding="utf-8") as f:
            f.write(json.dumps(block, sort_keys=True, separators=(",", ":")) + "\n")

    def _rewrite_file(self) -> None:
        if not self.datadir:
            return
        tmp = self._blocks_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for b in self.blocks:
                f.write(json.dumps(b, sort_keys=True, separators=(",", ":")) + "\n")
        os.replace(tmp, self._blocks_path())

    def _load_from_file(self, path: str) -> None:
        with open(path, encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        if not lines:
            raise ValueError("blocks.jsonl is empty")
        genesis = json.loads(lines[0])
        if block_hash(genesis) != block_hash(make_genesis_block(self.params)):
            raise ValueError("stored genesis block does not match expected genesis")
        self._apply_genesis(genesis)
        for line in lines[1:]:
            block = json.loads(line)
            ok, err = self.add_block(block, persist=False)
            if not ok:
                raise ValueError(f"stored block at height {block.get('height')} invalid: {err}")

    # ------------------------------------------------------------ model / PoW
    def model_for_height(self, height: int):
        """Model for mining/validating a block at ``height``.

        epoch = height // DIFF_WINDOW; seed = epoch_seed(hash of the
        last block of the previous epoch) -- for epoch 0, the genesis
        block hash. Raises RuntimeError if epochcore.model is absent.
        """
        if _model is None:
            raise RuntimeError("epochcore.model is not available; cannot check PoW")
        p = self.params
        epoch = height // p.diff_window
        if epoch == 0:
            seed_input = bytes.fromhex(block_hash(self.blocks[0]))
        else:
            last_prev_epoch = self.blocks[epoch * p.diff_window - 1]
            seed_input = bytes.fromhex(block_hash(last_prev_epoch))
        seed = _model.epoch_seed(seed_input, epoch)
        return _model.derive_model(seed)

    def model_seed_for_height(self, height: int) -> str:
        """Hex model seed for a block at ``height`` (the seed the
        miner needs; see model_for_height). epochcore.miner reads
        this from getblocktemplate as ``model_seed``."""
        if _model is None:
            raise RuntimeError("epochcore.model is not available")
        p = self.params
        epoch = height // p.diff_window
        if epoch == 0:
            seed_input = bytes.fromhex(block_hash(self.blocks[0]))
        else:
            last_prev_epoch = self.blocks[epoch * p.diff_window - 1]
            seed_input = bytes.fromhex(block_hash(last_prev_epoch))
        return _model.epoch_seed(seed_input, epoch).hex()

    def check_pow(self, block: dict) -> tuple[bool, str | None]:
        if _model is None:
            return False, "epochcore.model is not available"
        try:
            model = self.model_for_height(block["height"])
            header = {k: block[k] for k in
                      ("height", "prev_hash", "timestamp", "merkle_root", "nonce", "target_bits")}
            ok = _model.check_pow(header, model)
        except Exception as exc:  # model bug / bad header shape
            return False, f"PoW check failed: {exc}"
        return (True, None) if ok else (False, "proof of work below target not met")

    # ------------------------------------------------------------ tx validation
    def validate_tx(self, tx: dict, utxo: dict | None = None,
                    spent_extra: set | None = None) -> tuple[bool, str | None, int]:
        """Validate a non-coinbase tx against ``utxo`` (default: live set).
        Returns (ok, error, fee). Does NOT mutate anything."""
        utxo = self.utxo if utxo is None else utxo
        spent_extra = spent_extra or set()
        if not isinstance(tx, dict):
            return False, "tx is not an object", 0
        if is_coinbase(tx):
            return False, "coinbase tx passed to validate_tx", 0
        inputs = tx.get("inputs")
        outputs = tx.get("outputs")
        if not isinstance(inputs, list) or not inputs:
            return False, "tx has no inputs", 0
        if not isinstance(outputs, list) or not outputs:
            return False, "tx has no outputs", 0
        try:
            txid = compute_txid(tx)
        except Exception as exc:
            return False, f"txid computation failed: {exc}", 0
        txid_bytes = bytes.fromhex(txid)
        seen_inputs: set = set()
        total_in = 0
        for inp in inputs:
            if not isinstance(inp, dict):
                return False, "input is not an object", 0
            itxid, vout = inp.get("txid"), inp.get("vout")
            if not _is_hex64(itxid) or not _is_int(vout) or vout < 0:
                return False, "input has bad txid/vout", 0
            key = (itxid.lower(), vout)
            if key in seen_inputs:
                return False, "duplicate input within tx", 0
            seen_inputs.add(key)
            if key in spent_extra:
                return False, "input already spent (in-block double-spend)", 0
            entry = utxo.get(key)
            if entry is None:
                return False, f"input {itxid}:{vout} not in UTXO set", 0
            pubkey_hex, sig_hex = inp.get("pubkey"), inp.get("sig")
            if not isinstance(pubkey_hex, str) or not isinstance(sig_hex, str):
                return False, "input missing pubkey/sig", 0
            try:
                pubkey = bytes.fromhex(pubkey_hex)
                sig = bytes.fromhex(sig_hex)
            except ValueError:
                return False, "pubkey/sig are not valid hex", 0
            try:
                addr = _address_from_pubkey(pubkey)
            except Exception as exc:
                return False, f"address derivation failed: {exc}", 0
            if addr != entry["address"]:
                return False, "pubkey does not match UTXO address", 0
            if not _verify_signature(pubkey, txid_bytes, sig):
                return False, "signature verification failed", 0
            total_in += entry["amount"]
        total_out = 0
        for out in outputs:
            if not isinstance(out, dict):
                return False, "output is not an object", 0
            if not isinstance(out.get("address"), str) or not out["address"]:
                return False, "output has bad address", 0
            amount = out.get("amount")
            if not _is_int(amount) or amount < 0:
                return False, "output has bad amount", 0
            total_out += amount
        fee = total_in - total_out
        if fee < 0:
            return False, "outputs exceed inputs (negative fee)", 0
        return True, None, fee

    # ------------------------------------------------------------ block validation
    def next_target_bits(self, next_height: int | None = None) -> int:
        if next_height is None:
            next_height = len(self.blocks)
        return compute_next_bits(self.params, self.blocks, next_height)

    def validate_block(self, block: dict) -> tuple[bool, str | None]:
        p = self.params
        if not isinstance(block, dict):
            return False, "block is not an object"
        for field in ("height", "prev_hash", "timestamp", "merkle_root", "nonce", "target_bits", "txs"):
            if field not in block:
                return False, f"block missing field {field}"
        height = block["height"]
        if not _is_int(height) or height < 0:
            return False, "block has bad height"
        if not self.blocks:
            return False, "chain has no genesis"
        if height == 0:
            # Genesis is fixed; only an exact match is valid.
            if block_hash(block) == block_hash(make_genesis_block(p)):
                return True, None
            return False, "genesis block does not match expected genesis"
        if height != len(self.blocks):
            return False, f"block height {height} != expected {len(self.blocks)}"
        prev = self.blocks[-1]
        if block["prev_hash"] != block_hash(prev):
            return False, "prev_hash does not match tip"
        if not _is_int(block["timestamp"]) or block["timestamp"] < prev["timestamp"]:
            return False, "timestamp is before previous block"
        if not _is_int(block["target_bits"]):
            return False, "target_bits is not an integer"
        if block["target_bits"] != self.next_target_bits(height):
            return False, (
                f"target_bits {block['target_bits']} != expected "
                f"{self.next_target_bits(height)}"
            )
        if not _is_hex64(block["merkle_root"]):
            return False, "merkle_root is not 64 hex chars"
        txs = block["txs"]
        if not isinstance(txs, list) or not txs:
            return False, "block has no transactions"
        try:
            if compute_merkle_root(block) != block["merkle_root"].lower():
                return False, "merkle_root mismatch"
        except Exception as exc:
            return False, f"merkle computation failed: {exc}"
        coinbase = txs[0]
        if not is_coinbase(coinbase):
            return False, "first tx is not coinbase"
        if not isinstance(coinbase.get("outputs"), list) or len(coinbase["outputs"]) != 1:
            return False, "coinbase must have exactly one output"
        cb_amount = coinbase["outputs"][0].get("amount")
        if not _is_int(cb_amount) or cb_amount < 0:
            return False, "coinbase has bad amount"
        # BIP30-style: a coinbase output must not collide with an
        # already-unspent output of the same (txid, vout). Compliant
        # miners set message="height=<height>", so their coinbase txids
        # are unique; this guards against message-less duplicates.
        try:
            cb_txid = compute_txid(coinbase)
        except Exception as exc:
            return False, f"coinbase txid computation failed: {exc}"
        if (cb_txid, 0) in self.utxo:
            return False, "coinbase txid already unspent (duplicate coinbase)"
        # Validate non-coinbase txs sequentially against a working UTXO copy.
        working_utxo = dict(self.utxo)
        spent: set = set()
        total_fees = 0
        seen_txids: set = set()
        for tx in txs[1:]:
            if is_coinbase(tx):
                return False, "coinbase tx in non-first position"
            try:
                txid = compute_txid(tx)
            except Exception as exc:
                return False, f"txid computation failed: {exc}"
            if txid in seen_txids:
                return False, "duplicate tx in block"
            seen_txids.add(txid)
            ok, err, fee = self.validate_tx(tx, utxo=working_utxo, spent_extra=spent)
            if not ok:
                return False, f"invalid tx {txid[:16]}...: {err}"
            total_fees += fee
            for inp in tx["inputs"]:
                key = (inp["txid"].lower(), inp["vout"])
                spent.add(key)
                working_utxo.pop(key, None)
            for vout, out in enumerate(tx["outputs"]):
                working_utxo[(txid, vout)] = {"address": out["address"], "amount": out["amount"]}
        expected_cb = block_reward(p, height) + total_fees
        if cb_amount != expected_cb:
            return False, (
                f"coinbase amount {cb_amount} != reward {block_reward(p, height)} "
                f"+ fees {total_fees} = {expected_cb}"
            )
        # PoW last (most expensive check).
        return self.check_pow(block)

    # ------------------------------------------------------------ apply / add
    def _apply_genesis(self, genesis: dict) -> None:
        self.blocks = [genesis]
        self.block_by_hash = {block_hash(genesis): 0}
        self.utxo = {}
        self._apply_tx_outputs(genesis["txs"][0])

    def _apply_tx_outputs(self, tx: dict) -> None:
        txid = compute_txid(tx)
        for vout, out in enumerate(tx["outputs"]):
            self.utxo[(txid, vout)] = {"address": out["address"], "amount": out["amount"]}

    def _apply_block(self, block: dict) -> None:
        for tx in block["txs"]:
            if not is_coinbase(tx):
                for inp in tx["inputs"]:
                    self.utxo.pop((inp["txid"].lower(), inp["vout"]), None)
            self._apply_tx_outputs(tx)
        self.block_by_hash[block_hash(block)] = len(self.blocks)
        self.blocks.append(block)
        # Drop confirmed / now-invalid mempool txs.
        confirmed = {compute_txid(tx) for tx in block["txs"]}
        for txid in list(self.mempool):
            if txid in confirmed:
                del self.mempool[txid]

    def add_block(self, block: dict, persist: bool = True) -> tuple[bool, str | None]:
        ok, err = self.validate_block(block)
        if not ok:
            return False, err
        self._apply_block(block)
        if persist:
            self._append_to_file(block)
        return True, None

    # ------------------------------------------------------------ reorg
    def reorg_to_chain(self, candidate_blocks: list) -> tuple[bool, str | None]:
        """Replace the tip with ``candidate_blocks`` (a FULL chain from
        genesis) iff it is longer than ours and every block validates.
        Rebuilds the UTXO set from the new chain. Returns (ok, error)."""
        if not candidate_blocks:
            return False, "candidate chain is empty"
        if len(candidate_blocks) <= len(self.blocks):
            return False, "candidate chain is not longer"
        if block_hash(candidate_blocks[0]) != block_hash(make_genesis_block(self.params)):
            return False, "candidate genesis does not match"
        temp = ChainState(self.params, datadir=None)
        for block in candidate_blocks[1:]:
            ok, err = temp.add_block(block, persist=False)
            if not ok:
                return False, f"fork block {block.get('height')}: {err}"
        # Valid and longer: adopt it.
        self.blocks = temp.blocks
        self.block_by_hash = temp.block_by_hash
        self.utxo = temp.utxo
        # Prune mempool: drop confirmed txs and txs no longer valid.
        for txid in list(self.mempool):
            tx = self.mempool[txid]
            ok, _, _ = self.validate_tx(tx)
            if not ok:
                del self.mempool[txid]
        self._rewrite_file()
        return True, None

    # ------------------------------------------------------------ mempool / template
    def add_to_mempool(self, tx: dict) -> tuple[bool, str | None, str | None]:
        """Validate a tx against the live UTXO set + mempool and, if
        valid, add it. Returns (ok, error, txid)."""
        if is_coinbase(tx):
            return False, "coinbase tx cannot enter the mempool", None
        try:
            txid = compute_txid(tx)
        except Exception as exc:
            return False, f"txid computation failed: {exc}", None
        if txid in self.mempool:
            return False, "tx already in mempool", txid
        spent_in_mempool = set()
        for mtx in self.mempool.values():
            for inp in mtx["inputs"]:
                spent_in_mempool.add((inp["txid"].lower(), inp["vout"]))
        ok, err, _fee = self.validate_tx(tx, spent_extra=spent_in_mempool)
        if not ok:
            return False, err, txid
        self.mempool[txid] = tx
        return True, None, txid

    def getblocktemplate(self, address: str | None = None) -> dict:
        """Template for the next block. ``txs`` are the selected
        mempool txs (non-coinbase); the coinbase tx itself is also
        returned as ``coinbase_tx`` (extra field, not in the spec's
        minimal template) so a miner need not rebuild it. The miner
        address defaults to the node's --mine-to address, else the
        genesis address (unspendable placeholder)."""
        p = self.params
        height = len(self.blocks)
        prev_hash = self.tip_hash
        target_bits = self.next_target_bits(height)
        timestamp = max(int(time.time()), self.tip["timestamp"])
        # Select mempool txs that are still valid, in txid order.
        working_utxo = dict(self.utxo)
        spent: set = set()
        selected: list = []
        total_fees = 0
        for txid in sorted(self.mempool):
            tx = self.mempool[txid]
            ok, _err, fee = self.validate_tx(tx, utxo=working_utxo, spent_extra=spent)
            if not ok:
                continue
            selected.append(tx)
            total_fees += fee
            for inp in tx["inputs"]:
                key = (inp["txid"].lower(), inp["vout"])
                spent.add(key)
                working_utxo.pop(key, None)
            for vout, out in enumerate(tx["outputs"]):
                working_utxo[(compute_txid(tx), vout)] = {
                    "address": out["address"], "amount": out["amount"]}
        coinbase_value = block_reward(p, height) + total_fees
        miner_address = address or self.default_miner_address or GENESIS_ADDRESS
        # message="height=<height>" makes this coinbase's txid unique
        # per block (see types.compute_txid); the miner rebuilds the
        # identical coinbase from (address, coinbase_value, height),
        # so this template's merkle_root matches the mined block's.
        coinbase_tx = make_coinbase(miner_address, coinbase_value,
                                    message=f"height={height}")
        all_txs = [coinbase_tx] + selected
        from .types import merkle_root as _merkle_root
        template = {
            "height": height,
            "prev_hash": prev_hash,
            "merkle_root": _merkle_root([compute_txid(tx) for tx in all_txs]),
            "timestamp": timestamp,
            "target_bits": target_bits,
            "coinbase_value": coinbase_value,
            "txs": selected,
            "coinbase_tx": coinbase_tx,
        }
        # Model seed for the miner (epochcore.miner reads "model_seed";
        # without it the miner can only guess the seed from prev_hash,
        # which is correct for the first block of epoch 0 only).
        try:
            template["model_seed"] = self.model_seed_for_height(height)
        except Exception:
            pass
        return template


if __name__ == "__main__":
    # Smoke check only; full self-test is src/test_chain.py.
    chain = ChainState(_params.TESTNET, datadir=None)
    print(f"genesis hash: {chain.tip_hash}")
    print(f"genesis address: {GENESIS_ADDRESS}")
    print(f"genesis balance: {chain.get_balance(GENESIS_ADDRESS)} uEPOCH")
    print(f"reward @0: {block_reward(_params.TESTNET, 0)}")
    print(f"reward @100: {block_reward(_params.TESTNET, 100)}")
    print("run src/test_chain.py for the full self-test")
