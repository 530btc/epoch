"""EPOCH AI-model PoW puzzle (implementation.md section 5).

Testnet-only reference implementation. Pure-Python integer arithmetic
only (stdlib ``hashlib``); no floats, no numpy, no ML frameworks, so the
puzzle result is bit-identical on any machine.

Architecture (fixed): 16 int8 -> hidden 8 int8 -> 8 int8.
  h   = ReLU(clamp_s8((W1 @ x + b1) >> 8))
  out = clamp_s8((W2 @ h + b2) >> 8)

Weights are derived deterministically from chain state only: the seed is
``sha256(last block hash of the previous epoch)`` (for epoch 0, the
genesis block hash). The byte stream is a SHA-256 counter-mode PRG:
``stream = sha256(seed || counter_le32)`` concatenated, counter starting
at 0.

DEVIATION FROM implementation.md section 5 (bias scale) -- READ BEFORE
CHANGING. Section 5 says biases are int32 values taken straight from
4-byte little-endian PRG words and used as ``(W @ x + b) >> 8``. That
literal reading is DEGENERATE and was measured, not guessed: a full-range
int32 bias has std ~1.24e9, while the int8 dot product has std ~2.2e4,
so the bias swamps the input by ~5 orders of magnitude. Across 5 seeds,
the literal model produced exactly 1 distinct output over 200 random
inputs each -- the puzzle digest would be CONSTANT across nonces, so
mining could never iterate to a valid block (a fixed digest is valid
with probability 2**-target_bits, and a tampered nonce would still pass
check_pow). The minimal fix, keeping the PRG layout, byte counts, int8
weights, int32 LE words, >>8 requant, ReLU and clamp exactly as
specified: the effective bias is the int32 word arithmetic-shifted
right by 16 (``b >> 16``), range +/-32767, std ~1.9e4, i.e. the same
order as the dot product. Measured after the fix: 77-129 distinct
outputs over 200 random inputs per seed, and mining finds 12-bit blocks
in ~thousands of nonces. The coordinator must ratify this scale (or
pick another) before launch -- it is consensus-critical and every node
must use the same value. The only place it lives is derive_model below.

Puzzle input for a candidate block:
  ``puzzle_input = sha256(prev_hash || merkle_root || timestamp_le64
  || nonce_le64)``; the first 16 bytes are the model input.
  ``digest = sha256(model_forward(puzzle_input))`` (hex).
A block is valid iff ``int(digest, 16) < 2 ** (256 - target_bits)``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

# Byte budget of the weight stream, in PRG order: W1, b1, W2, b2.
_W1_BYTES = 8 * 16   # 128
_B1_BYTES = 8 * 4    # 32
_W2_BYTES = 8 * 8    # 64
_B2_BYTES = 8 * 4    # 32
_TOTAL_BYTES = _W1_BYTES + _B1_BYTES + _W2_BYTES + _B2_BYTES  # 256


@dataclass(frozen=True)
class Model:
    """Quantized MLP: W1 8x16 int8, b1 8 int32, W2 8x8 int8, b2 8 int32.

    Weights are tuples of ints (rows are tuples) so a Model is immutable
    and hashable.
    """

    W1: tuple  # tuple[tuple[int, ...], ...], 8 rows x 16
    b1: tuple  # tuple[int, ...], 8
    W2: tuple  # tuple[tuple[int, ...], ...], 8 rows x 8
    b2: tuple  # tuple[int, ...], 8


def _to_int8(byte: int) -> int:
    """Map one stream byte to int8: b - 256 if b >= 128 else b."""
    return byte - 256 if byte >= 128 else byte


def _prg_stream(seed: bytes, nbytes: int) -> bytes:
    """SHA-256 counter-mode PRG: sha256(seed || counter_le32), counter 0,1,..."""
    out = bytearray()
    counter = 0
    while len(out) < nbytes:
        out += hashlib.sha256(seed + counter.to_bytes(4, "little")).digest()
        counter += 1
    return bytes(out[:nbytes])


def derive_model(seed: bytes) -> Model:
    """Derive the epoch model weights from ``seed`` (32 bytes).

    Stream layout (256 bytes total, PRG order): W1 (128 B, row-major),
    b1 (32 B = 8 x int32 little-endian, signed two's complement),
    W2 (64 B, row-major), b2 (32 B = 8 x int32 little-endian, signed).

    Bias scale (DEVIATION -- see module docstring): the effective bias
    is the int32 word arithmetic-shifted right by 16. Using the raw
    int32 word makes the model input-insensitive (measured: 1 distinct
    output per 200 random inputs) and the puzzle unminable; ``>> 16``
    puts the bias on the same scale as the int8 dot product.
    """
    if not isinstance(seed, (bytes, bytearray)):
        raise TypeError("seed must be bytes")
    stream = _prg_stream(bytes(seed), _TOTAL_BYTES)
    off = 0

    w1_raw = stream[off:off + _W1_BYTES]
    off += _W1_BYTES
    b1_raw = stream[off:off + _B1_BYTES]
    off += _B1_BYTES
    w2_raw = stream[off:off + _W2_BYTES]
    off += _W2_BYTES
    b2_raw = stream[off:off + _B2_BYTES]
    off += _B2_BYTES

    W1 = tuple(
        tuple(_to_int8(w1_raw[r * 16 + c]) for c in range(16))
        for r in range(8)
    )
    # int32 LE word, then >> 16 (bias-scale deviation, see docstring).
    b1 = tuple(
        int.from_bytes(b1_raw[i * 4:(i + 1) * 4], "little", signed=True) >> 16
        for i in range(8)
    )
    W2 = tuple(
        tuple(_to_int8(w2_raw[r * 8 + c]) for c in range(8))
        for r in range(8)
    )
    b2 = tuple(
        int.from_bytes(b2_raw[i * 4:(i + 1) * 4], "little", signed=True) >> 16
        for i in range(8)
    )
    return Model(W1=W1, b1=b1, W2=W2, b2=b2)


def _clamp_s8(value: int) -> int:
    if value > 127:
        return 127
    if value < -128:
        return -128
    return value


def model_forward(model: Model, inp: bytes) -> bytes:
    """Run the quantized MLP: 16 bytes in -> 8 bytes out.

    Input bytes map to int8 the same way as weights (b - 256 if b >= 128).
    ``>> 8`` is Python's arithmetic (floor) shift on ints, so it is
    sign-preserving and deterministic. Hidden layer: shift, then ReLU
    (negative -> 0), then clamp to int8 (ReLU-then-shift gives the same
    result, since the shift preserves sign). Output layer: shift, then
    clamp to int8 (no ReLU). Output bytes map back via ``v & 0xFF``.
    """
    if len(inp) != 16:
        raise ValueError("model input must be exactly 16 bytes")
    x = [_to_int8(b) for b in inp]

    h = []
    for r in range(8):
        acc = model.b1[r]
        row = model.W1[r]
        for i in range(16):
            acc += row[i] * x[i]
        v = acc >> 8
        if v < 0:
            v = 0
        elif v > 127:
            v = 127
        h.append(v)

    out = bytearray()
    for r in range(8):
        acc = model.b2[r]
        row = model.W2[r]
        for i in range(8):
            acc += row[i] * h[i]
        out.append(_clamp_s8(acc >> 8) & 0xFF)
    return bytes(out)


def epoch_seed(chain_tip_hash: bytes, epoch: int) -> bytes:
    """Seed for the model of ``epoch``.

    Rule (implementation.md section 5): for epoch 0 the caller passes the
    genesis block hash; for epoch > 0 the caller passes the last block
    hash of the previous epoch. In both cases the seed is
    ``sha256(chain_tip_hash)``. ``epoch`` is accepted for signature
    compatibility and documentation; the computation does not depend on
    it beyond the caller's choice of which hash to pass.
    """
    if not isinstance(chain_tip_hash, (bytes, bytearray)):
        raise TypeError("chain_tip_hash must be bytes")
    return hashlib.sha256(bytes(chain_tip_hash)).digest()


def puzzle_digest(prev_hash: str, merkle_root: str, timestamp: int,
                  nonce: int, model: Model) -> str:
    """Hex digest of the puzzle output for one candidate (header, nonce).

    ``puzzle_input = sha256(prev_hash_bytes || merkle_root_bytes ||
    timestamp_le64 || nonce_le64)``; first 16 bytes feed the model;
    ``digest = sha256(model_forward(input))``. ``prev_hash`` and
    ``merkle_root`` are 64-char hex strings. ``timestamp``/``nonce`` are
    unsigned 64-bit.
    """
    data = (
        bytes.fromhex(prev_hash)
        + bytes.fromhex(merkle_root)
        + int(timestamp).to_bytes(8, "little")
        + int(nonce).to_bytes(8, "little")
    )
    puzzle_input = hashlib.sha256(data).digest()
    return hashlib.sha256(model_forward(model, puzzle_input[:16])).hexdigest()


def check_pow(block_header: dict, model: Model) -> bool:
    """Recompute the puzzle digest from the header and test the target.

    Uses ``prev_hash``, ``merkle_root``, ``timestamp``, ``nonce`` and
    ``target_bits`` from ``block_header`` (``height`` is not needed).
    Valid iff ``int(digest, 16) < 2 ** (256 - target_bits)``.
    """
    digest = puzzle_digest(
        block_header["prev_hash"],
        block_header["merkle_root"],
        block_header["timestamp"],
        block_header["nonce"],
        model,
    )
    target_bits = int(block_header["target_bits"])
    if target_bits <= 0:
        return True  # target 2**256: every digest is below it
    if target_bits >= 256:
        return int(digest, 16) == 0  # target <= 1: only a zero digest passes
    return int(digest, 16) < (1 << (256 - target_bits))


def _self_test() -> bool:
    """Runnable self-test: ``PYTHONPATH=src python -m epochcore.model``."""
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
        ok = ok and cond

    seed_a = hashlib.sha256(b"epoch-0-genesis").digest()
    seed_b = hashlib.sha256(b"epoch-1").digest()
    m1 = derive_model(seed_a)
    m2 = derive_model(seed_a)
    m3 = derive_model(seed_b)
    check("derive_model deterministic (same seed)", m1 == m2)
    check("different seeds give different weights", m1 != m3)
    check("W1 shape 8x16", len(m1.W1) == 8 and all(len(r) == 16 for r in m1.W1))
    check("W2 shape 8x8", len(m1.W2) == 8 and all(len(r) == 8 for r in m1.W2))
    check("biases length 8", len(m1.b1) == 8 and len(m1.b2) == 8)
    check("weights in int8 range",
          all(-128 <= v <= 127 for row in m1.W1 for v in row)
          and all(-128 <= v <= 127 for row in m1.W2 for v in row))

    inp = bytes(range(16))
    out1 = model_forward(m1, inp)
    out2 = model_forward(m1, inp)
    out3 = model_forward(m3, inp)
    check("forward deterministic", out1 == out2)
    check("forward output is 8 bytes", len(out1) == 8)
    check("different models give different outputs", out1 != out3)
    # Input-sensitivity: the property mining depends on. The literal
    # spec (raw int32 biases) gives 1 distinct output per 200 inputs;
    # the >>16 bias scale must give many.
    import random as _random
    _rng = _random.Random(1234)
    _outs = {model_forward(m1, bytes(_rng.randrange(256) for _ in range(16)))
             for _ in range(200)}
    check(f"forward is input-sensitive ({len(_outs)} distinct / 200)",
          len(_outs) >= 50)
    try:
        model_forward(m1, b"\x00" * 15)
        check("forward rejects 15-byte input", False)
    except ValueError:
        check("forward rejects 15-byte input", True)

    check("epoch_seed == sha256(tip)",
          epoch_seed(b"\x00" * 32, 0) == hashlib.sha256(b"\x00" * 32).digest())

    d1 = puzzle_digest("00" * 32, "11" * 32, 1796000000, 0, m1)
    d2 = puzzle_digest("00" * 32, "11" * 32, 1796000000, 0, m1)
    check("puzzle_digest deterministic", d1 == d2 and len(d1) == 64)
    check("puzzle_digest changes with nonce",
          d1 != puzzle_digest("00" * 32, "11" * 32, 1796000000, 1, m1))

    header = {"prev_hash": "00" * 32, "merkle_root": "11" * 32,
              "timestamp": 1796000000, "nonce": 0, "target_bits": 0}
    check("check_pow target_bits=0 accepts anything", check_pow(header, m1))
    header["target_bits"] = 256
    check("check_pow target_bits=256 rejects nonzero digest",
          not check_pow(header, m1))
    print("model self-test:", "ALL PASS" if ok else "FAILURES PRESENT")
    return ok


if __name__ == "__main__":
    raise SystemExit(0 if _self_test() else 1)
