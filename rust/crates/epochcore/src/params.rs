//! Chain parameters (port of `epochcore/params.py`, spec section 3).
//!
//! Money is integer units "uEPOCH": 1 EPOCH = 10^8 uEPOCH.
//! Block reward 50 EPOCH = 5_000_000_000 uEPOCH.
//!
//! TESTNET uses accelerated parameters so halving / difficulty can be
//! observed in a test run. MAINNET constants are recorded here and must
//! never be silently swapped: code takes parameters from a config value
//! (`TESTNET` by default); pass `MAINNET` explicitly to use mainnet.
//!
//! Genesis: `GENESIS_TIME` = 1796000000 (fixed constant from the spec).
//! Genesis message: "The AI era has arrived."
//! The genesis coinbase pays to the address derived from the fixed
//! all-zero ML-DSA-65 pubkey placeholder. Nobody holds the
//! corresponding secret key, so genesis coins are unspendable by design.

/// uEPOCH per EPOCH.
pub const COIN: u64 = 100_000_000;
/// Initial block reward in uEPOCH (50 EPOCH).
pub const INITIAL_REWARD: u64 = 5_000_000_000;
/// Maximum supply in uEPOCH (21,000,000 EPOCH).
pub const MAX_SUPPLY_UEPOCH: u64 = 2_100_000_000_000_000;

/// Fixed genesis timestamp.
pub const GENESIS_TIME: u64 = 1_796_000_000;
/// Genesis coinbase message.
pub const GENESIS_MESSAGE: &str = "The AI era has arrived.";
/// Genesis prev_hash: 64 zeros.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// ML-DSA-65 public-key size (bytes). The genesis pubkey is this many
/// zero bytes.
pub const GENESIS_PUBKEY_LEN: usize = 1952;

/// The genesis pubkey: 1952 zero bytes (unspendable by design).
pub const GENESIS_PUBKEY: [u8; GENESIS_PUBKEY_LEN] = [0u8; GENESIS_PUBKEY_LEN];

/// Genesis address = `ep1` + base32 (RFC 4648, lowercase, no padding)
/// of sha256(`GENESIS_PUBKEY`)[:20].
///
/// Hardcoded as a const after verification against the Python value;
/// see the `genesis_address_matches_formula` test, which recomputes it
/// from `GENESIS_PUBKEY` via `crate::types::address_from_pubkey`.
pub const GENESIS_ADDRESS: &str = "ep1o6ixxgawm5yqfuu7ruo2np2yjt5oufx7";

/// One parameter set. Consensus constants are never mutated at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainParams {
    /// "testnet" or "mainnet".
    pub name: &'static str,
    /// Seconds per block (target).
    pub block_time_target: u64,
    /// Blocks per difficulty adjustment window.
    pub diff_window: u64,
    /// Blocks per halving.
    pub halving_interval: u64,
    /// Leading-zero bits of the genesis target.
    pub initial_bits: i64,
    /// Maximum supply in uEPOCH.
    pub max_supply_uepoch: u64,
    /// P2P port.
    pub p2p_port: u16,
    /// RPC port.
    pub rpc_port: u16,
    /// Fixed genesis timestamp.
    pub genesis_time: u64,
    /// Genesis coinbase message.
    pub genesis_message: &'static str,
}

impl ChainParams {
    /// Expected seconds per difficulty window.
    pub fn expected_window_seconds(&self) -> u64 {
        self.diff_window * self.block_time_target
    }
}

/// Testnet parameters (accelerated: 10 s blocks, 20-block windows,
/// 100-block halvings, 12 initial bits).
pub const TESTNET: ChainParams = ChainParams {
    name: "testnet",
    block_time_target: 10,
    diff_window: 20,
    halving_interval: 100,
    initial_bits: 12,
    max_supply_uepoch: MAX_SUPPLY_UEPOCH,
    p2p_port: 19333,
    rpc_port: 19332,
    genesis_time: GENESIS_TIME,
    genesis_message: GENESIS_MESSAGE,
};

/// Mainnet parameters (frozen). Ports are placeholders (TBD in the
/// spec); testnet ports are kept.
pub const MAINNET: ChainParams = ChainParams {
    name: "mainnet",
    block_time_target: 600,
    diff_window: 2016,
    halving_interval: 210_000,
    initial_bits: 20,
    max_supply_uepoch: MAX_SUPPLY_UEPOCH,
    p2p_port: 19333,
    rpc_port: 19332,
    genesis_time: GENESIS_TIME,
    genesis_message: GENESIS_MESSAGE,
};

/// Block subsidy (uEPOCH) at `height`.
///
/// halvings = height // halving_interval;
/// reward = 5_000_000_000 >> halvings (0 once halvings >= 33).
pub fn block_reward(params: &ChainParams, height: u64) -> u64 {
    let halvings = height / params.halving_interval;
    if halvings >= 33 {
        return 0;
    }
    INITIAL_REWARD >> halvings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testnet_constants() {
        assert_eq!(TESTNET.name, "testnet");
        assert_eq!(TESTNET.block_time_target, 10);
        assert_eq!(TESTNET.diff_window, 20);
        assert_eq!(TESTNET.halving_interval, 100);
        assert_eq!(TESTNET.initial_bits, 12);
        assert_eq!(TESTNET.p2p_port, 19333);
        assert_eq!(TESTNET.rpc_port, 19332);
        assert_eq!(TESTNET.expected_window_seconds(), 200);
    }

    #[test]
    fn mainnet_constants() {
        assert_eq!(MAINNET.name, "mainnet");
        assert_eq!(MAINNET.block_time_target, 600);
        assert_eq!(MAINNET.diff_window, 2016);
        assert_eq!(MAINNET.halving_interval, 210_000);
        assert_eq!(MAINNET.initial_bits, 20);
        assert_eq!(MAINNET.p2p_port, 19333);
        assert_eq!(MAINNET.rpc_port, 19332);
        assert_eq!(MAINNET.expected_window_seconds(), 2016 * 600);
    }

    #[test]
    fn money_constants() {
        assert_eq!(COIN, 100_000_000);
        assert_eq!(INITIAL_REWARD, 5_000_000_000);
        assert_eq!(MAX_SUPPLY_UEPOCH, 21_000_000 * COIN);
        assert_eq!(GENESIS_TIME, 1_796_000_000);
        assert_eq!(GENESIS_MESSAGE, "The AI era has arrived.");
        assert_eq!(GENESIS_PREV_HASH, "00".repeat(32));
        assert_eq!(GENESIS_PUBKEY.len(), 1952);
        assert!(GENESIS_PUBKEY.iter().all(|&b| b == 0));
    }

    #[test]
    fn genesis_address_matches_formula() {
        // The hardcoded GENESIS_ADDRESS must equal the value computed
        // from GENESIS_PUBKEY by the address formula (Python value in
        // vectors.json `crypto.genesis_address`).
        assert_eq!(
            crate::types::address_from_pubkey(&GENESIS_PUBKEY),
            GENESIS_ADDRESS
        );
        assert_eq!(GENESIS_ADDRESS, "ep1o6ixxgawm5yqfuu7ruo2np2yjt5oufx7");
    }

    #[test]
    fn reward_testnet_vectors() {
        // vectors.json `types`: reward_h0/99/100/200/3300.
        assert_eq!(block_reward(&TESTNET, 0), 5_000_000_000);
        assert_eq!(block_reward(&TESTNET, 99), 5_000_000_000);
        assert_eq!(block_reward(&TESTNET, 100), 2_500_000_000);
        assert_eq!(block_reward(&TESTNET, 200), 1_250_000_000);
        assert_eq!(block_reward(&TESTNET, 3300), 0);
        // Halving boundary: 33 halvings -> 0 (height 3300 on testnet).
        assert_eq!(block_reward(&TESTNET, 3299), 5_000_000_000 >> 32);
        assert_eq!(block_reward(&TESTNET, 3200), 5_000_000_000 >> 32);
    }

    #[test]
    fn reward_mainnet() {
        assert_eq!(block_reward(&MAINNET, 0), 5_000_000_000);
        assert_eq!(block_reward(&MAINNET, 209_999), 5_000_000_000);
        assert_eq!(block_reward(&MAINNET, 210_000), 2_500_000_000);
        assert_eq!(block_reward(&MAINNET, 210_000 * 33), 0);
    }
}
