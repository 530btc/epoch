"""EPOCH crypto — ML-DSA-65 signatures and address derivation (TESTNET ONLY).

Thin wrapper around ``pqcrypto.sign.ml_dsa_65`` (NIST FIPS 204 ML-DSA-65).
No lattice cryptography is implemented here; do not roll your own.

Public interface (exactly as specified in docs/implementation.md §4):
    generate_keypair() -> (pubkey_bytes, seckey_bytes)
    sign(seckey_bytes, msg_bytes) -> sig_bytes
    verify(pubkey_bytes, msg_bytes, sig_bytes) -> bool
    address_from_pubkey(pubkey_bytes) -> str
    keypair_to_hex(pubkey_bytes, seckey_bytes) -> (pubkey_hex, seckey_hex)
    keypair_from_hex(pubkey_hex, seckey_hex) -> (pubkey_bytes, seckey_bytes)

Address format (implementation.md §4):
    address = "ep1" + base32(RFC 4648, lowercase, no padding) of sha256(pubkey)[:20]
    A 20-byte hash encodes to exactly 32 base32 characters, so every address
    is 35 characters long and starts with "ep1".

There is NO ``pubkey_from_address``: the address is a one-way hash of the
public key, so the public key cannot be recovered from an address. (The
public key is revealed in a transaction's inputs when its owner spends.)

Sizes (ML-DSA-65): public key 1952 bytes, secret key 4032 bytes,
signature 3309 bytes.

All bytes are handled as ``bytes`` internally; hex strings appear only at
JSON / storage boundaries (see keypair_to_hex / keypair_from_hex and
wallet.py).
"""

from __future__ import annotations

import base64
import hashlib

from pqcrypto.sign import ml_dsa_65 as _ml_dsa

__all__ = [
    "generate_keypair",
    "sign",
    "verify",
    "address_from_pubkey",
    "keypair_to_hex",
    "keypair_from_hex",
    "PUBLIC_KEY_SIZE",
    "SECRET_KEY_SIZE",
    "SIGNATURE_SIZE",
]

PUBLIC_KEY_SIZE = 1952
SECRET_KEY_SIZE = 4032
SIGNATURE_SIZE = 3309

# Cross-check the library's own size constants at import time so a
# different pqcrypto / ML-DSA parameter set can never silently slip in.
assert _ml_dsa.PUBLIC_KEY_SIZE == PUBLIC_KEY_SIZE
assert _ml_dsa.SECRET_KEY_SIZE == SECRET_KEY_SIZE
assert _ml_dsa.SIGNATURE_SIZE == SIGNATURE_SIZE


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh ML-DSA-65 keypair.

    Returns (pubkey_bytes, seckey_bytes). The secret key must be kept
    private (see wallet.py keystore handling).
    """
    pubkey, seckey = _ml_dsa.keygen()
    return bytes(pubkey), bytes(seckey)


def sign(seckey_bytes: bytes, msg_bytes: bytes) -> bytes:
    """Sign ``msg_bytes`` with ``seckey_bytes``; returns the signature bytes.

    Raises ValueError/TypeError on a malformed secret key (wrong type or
    length) — callers that must never raise should validate first.
    """
    if not isinstance(seckey_bytes, (bytes, bytearray)):
        raise TypeError("seckey must be bytes")
    if len(seckey_bytes) != SECRET_KEY_SIZE:
        raise ValueError(
            f"seckey must be {SECRET_KEY_SIZE} bytes, got {len(seckey_bytes)}"
        )
    if not isinstance(msg_bytes, (bytes, bytearray)):
        raise TypeError("msg must be bytes")
    return bytes(_ml_dsa.sign(bytes(seckey_bytes), bytes(msg_bytes)))


def verify(pubkey_bytes: bytes, msg_bytes: bytes, sig_bytes: bytes) -> bool:
    """Verify an ML-DSA-65 signature.

    Returns True on a valid signature, False otherwise. Never raises on
    bad input: wrong lengths, wrong types, truncated / tampered signatures
    and tampered messages all return False.
    """
    try:
        if not isinstance(pubkey_bytes, (bytes, bytearray)):
            return False
        if not isinstance(msg_bytes, (bytes, bytearray)):
            return False
        if not isinstance(sig_bytes, (bytes, bytearray)):
            return False
        if len(pubkey_bytes) != PUBLIC_KEY_SIZE:
            return False
        if len(sig_bytes) != SIGNATURE_SIZE:
            return False
        _ml_dsa.verify(
            bytes(pubkey_bytes), bytes(msg_bytes), bytes(sig_bytes)
        )
        return True
    except Exception:
        # pqcrypto raises InvalidSignatureError on a bad signature and
        # ValueError on malformed inputs; both (and anything else) mean
        # "not a valid signature" here by contract.
        return False


def address_from_pubkey(pubkey_bytes: bytes) -> str:
    """Derive an EPOCH address from an ML-DSA public key.

    address = "ep1" + base32(RFC 4648, lowercase, no padding) of
    sha256(pubkey)[:20]. Deterministic: the same pubkey always yields
    the same address.
    """
    if not isinstance(pubkey_bytes, (bytes, bytearray)):
        raise TypeError("pubkey must be bytes")
    if len(pubkey_bytes) != PUBLIC_KEY_SIZE:
        raise ValueError(
            f"pubkey must be {PUBLIC_KEY_SIZE} bytes, got {len(pubkey_bytes)}"
        )
    digest = hashlib.sha256(bytes(pubkey_bytes)).digest()[:20]
    encoded = base64.b32encode(digest).decode("ascii").lower().rstrip("=")
    return "ep1" + encoded


def keypair_to_hex(
    pubkey_bytes: bytes, seckey_bytes: bytes
) -> tuple[str, str]:
    """Serialize a keypair to hex strings (for JSON wallet storage).

    Returns (pubkey_hex, seckey_hex). Accepts a single (pubkey, seckey)
    tuple as the first argument as a convenience.
    """
    if isinstance(pubkey_bytes, (tuple, list)) and seckey_bytes is None:
        pubkey_bytes, seckey_bytes = pubkey_bytes
    if not isinstance(pubkey_bytes, (bytes, bytearray)) or not isinstance(
        seckey_bytes, (bytes, bytearray)
    ):
        raise TypeError("keypair_to_hex expects bytes")
    if len(pubkey_bytes) != PUBLIC_KEY_SIZE:
        raise ValueError(
            f"pubkey must be {PUBLIC_KEY_SIZE} bytes, got {len(pubkey_bytes)}"
        )
    if len(seckey_bytes) != SECRET_KEY_SIZE:
        raise ValueError(
            f"seckey must be {SECRET_KEY_SIZE} bytes, got {len(seckey_bytes)}"
        )
    return bytes(pubkey_bytes).hex(), bytes(seckey_bytes).hex()


def keypair_from_hex(
    pubkey_hex: str, seckey_hex: str | None = None
) -> tuple[bytes, bytes]:
    """Deserialize a keypair from hex strings (inverse of keypair_to_hex).

    Accepts either two hex strings, a (pubkey_hex, seckey_hex) tuple, or a
    dict with "pubkey_hex" / "seckey_hex" keys. Raises ValueError on
    malformed hex or wrong decoded lengths.
    """
    if isinstance(pubkey_hex, dict):
        seckey_hex = pubkey_hex.get("seckey_hex")
        pubkey_hex = pubkey_hex.get("pubkey_hex")
    elif isinstance(pubkey_hex, (tuple, list)) and seckey_hex is None:
        pubkey_hex, seckey_hex = pubkey_hex
    if not isinstance(pubkey_hex, str) or not isinstance(seckey_hex, str):
        raise TypeError("keypair_from_hex expects hex strings")
    try:
        pubkey = bytes.fromhex(pubkey_hex)
        seckey = bytes.fromhex(seckey_hex)
    except ValueError as exc:
        raise ValueError(f"invalid hex in keypair: {exc}") from exc
    if len(pubkey) != PUBLIC_KEY_SIZE:
        raise ValueError(
            f"pubkey must decode to {PUBLIC_KEY_SIZE} bytes, "
            f"got {len(pubkey)}"
        )
    if len(seckey) != SECRET_KEY_SIZE:
        raise ValueError(
            f"seckey must decode to {SECRET_KEY_SIZE} bytes, "
            f"got {len(seckey)}"
        )
    return pubkey, seckey


def _self_test() -> None:
    """Runnable self-test: python -m epochcore.crypto"""
    checks = []

    def check(name: str, ok: bool) -> None:
        checks.append((name, ok))
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")

    print("epochcore.crypto self-test")
    pubkey, seckey = generate_keypair()
    check("keygen sizes (pk 1952, sk 4032)", len(pubkey) == 1952 and len(seckey) == 4032)
    check("keygen returns distinct keys on repeat",
          generate_keypair()[0] != pubkey)

    msg = b"epoch testnet message"
    sig = sign(seckey, msg)
    check("signature size 3309", len(sig) == SIGNATURE_SIZE)
    check("sign/verify round-trip", verify(pubkey, msg, sig))
    check("tampered message fails", not verify(pubkey, b"epoch testnet messagf", sig))
    check("tampered signature fails", not verify(pubkey, msg, sig[:-1] + bytes([sig[-1] ^ 1])))
    check("wrong pubkey fails", not verify(generate_keypair()[0], msg, sig))
    check("garbage inputs return False, not raise",
          verify(b"short", msg, sig) is False
          and verify(pubkey, msg, b"short") is False
          and verify(None, msg, sig) is False)  # type: ignore[arg-type]

    addr = address_from_pubkey(pubkey)
    expected = "ep1" + base64.b32encode(
        hashlib.sha256(pubkey).digest()[:20]
    ).decode().lower().rstrip("=")
    check("address deterministic and matches spec formula",
          addr == expected and addr == address_from_pubkey(pubkey))
    check("address shape (ep1 + 32 chars, 35 total)",
          len(addr) == 35 and addr.startswith("ep1"))

    pk_hex, sk_hex = keypair_to_hex(pubkey, seckey)
    pk2, sk2 = keypair_from_hex(pk_hex, sk_hex)
    check("keypair hex round-trip", pk2 == pubkey and sk2 == seckey)
    check("hex round-trip still verifies",
          verify(pk2, msg, sign(sk2, msg)))
    try:
        keypair_from_hex("00", sk_hex)
        check("keypair_from_hex rejects bad length", False)
    except ValueError:
        check("keypair_from_hex rejects bad length", True)

    failed = [n for n, ok in checks if not ok]
    print(f"crypto self-test: {len(checks) - len(failed)}/{len(checks)} passed")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    _self_test()
