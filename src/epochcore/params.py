"""Chain parameters (docs/implementation.md section 3).

Money is integer units "uEPOCH": 1 EPOCH = 10**8 uEPOCH.
Block reward 50 EPOCH = 5_000_000_000 uEPOCH.

TESTNET uses accelerated parameters so halving / difficulty can be
observed in a test run. MAINNET constants are recorded here and must
never be silently swapped: code takes parameters from a config object
(``TESTNET`` by default); pass ``MAINNET`` explicitly to use mainnet.

Genesis: GENESIS_TIME = 1796000000 (fixed constant from the spec;
note it decodes to 2026-11-30 00:53:20 UTC, not 2026-12-08 as the
spec's parenthetical suggests -- the numeric value is authoritative).
Genesis message: "The AI era has arrived."
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

# ---------------------------------------------------------------- money
COIN = 10 ** 8  # uEPOCH per EPOCH
INITIAL_REWARD_UEPOCH = 50 * COIN  # 5_000_000_000 uEPOCH
MAX_SUPPLY_UEPOCH = 21_000_000 * COIN  # 2_100_000_000_000_000 uEPOCH

# ---------------------------------------------------------------- genesis
GENESIS_TIME = 1796000000
GENESIS_MESSAGE = "The AI era has arrived."
GENESIS_PREV_HASH = "00" * 32  # 64 zeros

# ML-DSA-65 public-key size (pqcrypto.sign.ml_dsa_65.PUBLIC_KEY_SIZE).
# The genesis coinbase pays to the address derived from this fixed
# all-zero pubkey placeholder. Nobody holds the corresponding secret
# key, so genesis coins are unspendable by design.
GENESIS_PUBKEY = bytes(1952)


def _address_from_pubkey(pubkey_bytes: bytes) -> str:
    """Address = 'ep1' + base32 (RFC 4648, lowercase, no padding) of
    sha256(pubkey)[:20]. Duplicated here (tiny, pure hashlib) so
    params.py does not depend on types.py / crypto.py; the formula
    must match epochcore.types.address_from_pubkey exactly."""
    digest = hashlib.sha256(pubkey_bytes).digest()[:20]
    return "ep1" + base64.b32encode(digest).decode("ascii").lower().rstrip("=")


GENESIS_ADDRESS = _address_from_pubkey(GENESIS_PUBKEY)


@dataclass(frozen=True)
class ChainParams:
    """One parameter set. Frozen dataclass: consensus constants are
    never mutated at runtime."""

    name: str
    block_time_target: int  # seconds per block (target)
    diff_window: int  # blocks per difficulty adjustment window
    halving_interval: int  # blocks per halving
    initial_bits: int  # leading-zero bits of the genesis target
    max_supply_uepoch: int = MAX_SUPPLY_UEPOCH
    p2p_port: int = 19333
    rpc_port: int = 19332
    genesis_time: int = GENESIS_TIME
    genesis_message: str = GENESIS_MESSAGE

    @property
    def expected_window_seconds(self) -> int:
        return self.diff_window * self.block_time_target


TESTNET = ChainParams(
    name="testnet",
    block_time_target=10,
    diff_window=20,
    halving_interval=100,
    initial_bits=12,
    p2p_port=19333,
    rpc_port=19332,
)

MAINNET = ChainParams(
    name="mainnet",
    block_time_target=600,
    diff_window=2016,
    halving_interval=210000,
    initial_bits=20,
    # Ports TBD in the spec; keep testnet ports as placeholders.
    p2p_port=19333,
    rpc_port=19332,
)


def block_reward(params: ChainParams, height: int) -> int:
    """Block subsidy (uEPOCH) at ``height``.

    halvings = height // HALVING_INTERVAL;
    reward = 5_000_000_000 >> halvings (0 once halvings >= 33).
    """
    if height < 0:
        raise ValueError("height must be >= 0")
    halvings = height // params.halving_interval
    if halvings >= 33:
        return 0
    return INITIAL_REWARD_UEPOCH >> halvings
