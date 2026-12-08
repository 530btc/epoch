"""Canonical serialization, hashing, merkle root, Tx/Block helpers.

Contract (docs/implementation.md section 4):
  Canonical serialization: json.dumps(obj, sort_keys=True,
  separators=(",", ":")) encoded UTF-8. Hash = sha256(canonical).hexdigest().

  Address: "ep1" + base32 (RFC 4648, lowercase, no padding) of
  sha256(pubkey_bytes)[:20].

  txid = sha256(canonical JSON of {"inputs": [{"txid","vout"}...],
  "outputs": [...]}) -- WITHOUT pubkey/sig. Signature = ML-DSA sign
  of the raw txid bytes. Coinbase txid is computed the same way,
  EXCEPT for one deviation (see compute_txid): a coinbase carrying a
  "message" field has that message included in its txid preimage.

  merkle_root = binary tree over txids; duplicate last if odd;
  single tx -> its txid; empty list -> sha256(b"") hexdigest.

  Block hash = sha256(canonical JSON of header fields
  height, prev_hash, timestamp, merkle_root, nonce, target_bits).
"""

from __future__ import annotations

import base64
import hashlib
import json

HEADER_FIELDS = ("height", "prev_hash", "timestamp", "merkle_root", "nonce", "target_bits")


# ---------------------------------------------------------------- canonical
def canonical_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_json(obj) -> str:
    return canonical_bytes(obj).decode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_obj(obj) -> str:
    """sha256(canonical JSON of obj).hexdigest()"""
    return sha256_hex(canonical_bytes(obj))


# ---------------------------------------------------------------- address
def address_from_pubkey(pubkey_bytes: bytes) -> str:
    """ep1 + base32(lowercase, no padding) of sha256(pubkey)[:20]."""
    if not isinstance(pubkey_bytes, (bytes, bytearray)):
        raise TypeError("pubkey_bytes must be bytes")
    digest = hashlib.sha256(bytes(pubkey_bytes)).digest()[:20]
    return "ep1" + base64.b32encode(digest).decode("ascii").lower().rstrip("=")


# ---------------------------------------------------------------- transactions
def txid_inputs(tx: dict) -> list:
    """Inputs stripped to {txid, vout} only (what the txid covers)."""
    return [{"txid": inp["txid"], "vout": inp["vout"]} for inp in tx.get("inputs", [])]


def compute_txid(tx: dict) -> str:
    """txid WITHOUT pubkey/sig.

    DEVIATION from implementation.md section 4 (coinbase uniqueness --
    see also epochcore.chain and epochcore.miner): the spec's literal
    formula hashes only {"inputs", "outputs"}, so two coinbases paying
    the same address the same amount (the common case: same miner,
    empty mempool, same reward) have the SAME txid. The UTXO set is
    keyed by (txid, vout), so the second such coinbase would overwrite
    the first in the UTXO set -- mined coins would silently vanish and
    M1's "20 blocks = 20 x 50 EPOCH" balance could never hold (measured:
    after blocks 1-2 to one miner the balance read 40 EPOCH, not 90).
    Fix, minimal and contained: a coinbase tx that carries a "message"
    field (extra fields are explicitly allowed in coinbase only, sec. 4)
    has that message included in its txid preimage, and miners set
    message = "height=<block height>" so every block's coinbase txid
    is unique. Non-coinbase txs are unaffected (they never carry a
    message; their preimage is exactly the spec's {"inputs","outputs"}).
    The genesis coinbase's message ("The AI era has arrived.") is
    likewise included in its txid. epochcore.miner defers txid to this
    function, so miner and node agree. Coordinator ratification needed
    before launch: this is consensus-critical.
    """
    stripped = {"inputs": txid_inputs(tx), "outputs": tx.get("outputs", [])}
    if not tx.get("inputs") and isinstance(tx.get("message"), str):
        stripped["message"] = tx["message"]
    return hash_obj(stripped)


def is_coinbase(tx: dict) -> bool:
    return not tx.get("inputs")


def make_coinbase(address: str, amount: int, message: str | None = None) -> dict:
    tx = {"inputs": [], "outputs": [{"address": address, "amount": int(amount)}]}
    if message is not None:
        tx["message"] = message
    return tx


def make_tx(inputs: list, outputs: list) -> dict:
    """inputs: [{txid, vout, pubkey, sig}] (hex strings); outputs:
    [{address, amount}]."""
    return {"inputs": list(inputs), "outputs": list(outputs)}


# ---------------------------------------------------------------- merkle / block hash
def merkle_root(txids: list) -> str:
    """Binary tree over txid hex strings; duplicate last if odd;
    single tx -> its txid."""
    if not txids:
        return sha256_hex(b"")
    level = [t.lower() for t in txids]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(sha256_hex(bytes.fromhex(left) + bytes.fromhex(right)))
        level = nxt
    return level[0]


def block_txids(block: dict) -> list:
    return [compute_txid(tx) for tx in block.get("txs", [])]


def compute_merkle_root(block: dict) -> str:
    return merkle_root(block_txids(block))


def block_header(block: dict) -> dict:
    return {k: block[k] for k in HEADER_FIELDS}


def block_hash(block: dict) -> str:
    """sha256(canonical JSON of the header fields only)."""
    return hash_obj(block_header(block))


def make_block(height: int, prev_hash: str, timestamp: int, txs: list,
               nonce: int, target_bits: int) -> dict:
    block = {
        "height": int(height),
        "prev_hash": prev_hash,
        "timestamp": int(timestamp),
        "merkle_root": merkle_root([compute_txid(tx) for tx in txs]),
        "nonce": int(nonce),
        "target_bits": int(target_bits),
        "txs": list(txs),
    }
    return block
