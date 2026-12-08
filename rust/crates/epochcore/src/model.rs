//! EPOCH AI-model PoW puzzle — Rust port of `epochcore/model.py`
//! (implementation.md section 5).
//!
//! Architecture (fixed): 16 int8 -> hidden 8 int8 -> 8 int8, all integer
//! arithmetic, no floats:
//!   h   = ReLU(clamp_s8((W1 @ x + b1) >> 8))
//!   out = clamp_s8((W2 @ h + b2) >> 8)
//!
//! CONSENSUS-CRITICAL BIAS SCALE (ratified deviation, see model.py and
//! implementation.md section 5): the int32 little-endian bias words from
//! the PRG stream are arithmetic-shifted right by 16 (`b >> 16`) before
//! use. The literal full-range int32 bias is degenerate (it swamps the
//! int8 dot product by ~5 orders of magnitude, giving 1 distinct output
//! per 200 random inputs) and unminable. Rust `>>` on `i32` is an
//! arithmetic (floor) shift, matching Python.
//!
//! Weights derivation: SHA-256 counter-mode PRG, `stream =
//! sha256(seed || counter_le32)`, counter from 0. Layout in PRG order:
//! W1 (128 B, row-major), b1 (32 B = 8 x int32 LE), W2 (64 B,
//! row-major), b2 (32 B = 8 x int32 LE). Bytes map to int8 via
//! `b - 256 if b >= 128 else b` (i.e. a plain `u8 as i8` reinterpret).

use sha2::{Digest, Sha256};

/// Quantized MLP: W1 8x16 int8, b1 8 int32, W2 8x8 int8, b2 8 int32.
///
/// Biases are stored as the *effective* values (already `>> 16`), exactly
/// as Python's `derive_model` returns them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Model {
    pub w1: [[i8; 16]; 8],
    pub b1: [i32; 8],
    pub w2: [[i8; 8]; 8],
    pub b2: [i32; 8],
}

/// Byte budget of the weight stream, in PRG order: W1, b1, W2, b2.
const W1_BYTES: usize = 8 * 16; // 128
const B1_BYTES: usize = 8 * 4; // 32
const W2_BYTES: usize = 8 * 8; // 64
const B2_BYTES: usize = 8 * 4; // 32
const TOTAL_BYTES: usize = W1_BYTES + B1_BYTES + W2_BYTES + B2_BYTES; // 256

/// SHA-256 counter-mode PRG: `sha256(seed || counter_le32)`, counter 0,1,...
fn prg_stream(seed: &[u8], nbytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(nbytes);
    let mut counter: u32 = 0;
    while out.len() < nbytes {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_le_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(nbytes);
    out
}

/// Derive the epoch model weights from `seed` (32 bytes).
///
/// Stream layout (256 bytes total, PRG order): W1 (128 B, row-major),
/// b1 (32 B = 8 x int32 little-endian, signed two's complement, then
/// `>> 16`), W2 (64 B, row-major), b2 (32 B = 8 x int32 little-endian,
/// then `>> 16`).
pub fn derive_model(seed: &[u8]) -> Model {
    let stream = prg_stream(seed, TOTAL_BYTES);
    let (w1_raw, rest) = stream.split_at(W1_BYTES);
    let (b1_raw, rest) = rest.split_at(B1_BYTES);
    let (w2_raw, b2_raw) = rest.split_at(W2_BYTES);
    debug_assert_eq!(b2_raw.len(), B2_BYTES);

    let mut w1 = [[0i8; 16]; 8];
    for r in 0..8 {
        for c in 0..16 {
            w1[r][c] = w1_raw[r * 16 + c] as i8;
        }
    }
    let mut b1 = [0i32; 8];
    for i in 0..8 {
        let word = i32::from_le_bytes(b1_raw[i * 4..(i + 1) * 4].try_into().unwrap());
        b1[i] = word >> 16;
    }
    let mut w2 = [[0i8; 8]; 8];
    for r in 0..8 {
        for c in 0..8 {
            w2[r][c] = w2_raw[r * 8 + c] as i8;
        }
    }
    let mut b2 = [0i32; 8];
    for i in 0..8 {
        let word = i32::from_le_bytes(b2_raw[i * 4..(i + 1) * 4].try_into().unwrap());
        b2[i] = word >> 16;
    }
    Model { w1, b1, w2, b2 }
}

fn clamp_s8(value: i32) -> i32 {
    if value > 127 {
        127
    } else if value < -128 {
        -128
    } else {
        value
    }
}

/// Run the quantized MLP: 16 bytes in -> 8 bytes out.
///
/// Input bytes map to int8 the same way as weights. Hidden layer: shift,
/// then ReLU (negative -> 0), then clamp to int8. Output layer: shift,
/// then clamp to int8 (no ReLU). Output bytes map back via `v & 0xFF`
/// (two's-complement byte, i.e. `as u8` on the clamped i32).
pub fn model_forward(model: &Model, inp: &[u8; 16]) -> [u8; 8] {
    let x: [i32; 16] = inp.map(|b| b as i8 as i32);

    let mut h = [0i32; 8];
    for r in 0..8 {
        let mut acc = model.b1[r];
        for i in 0..16 {
            acc += model.w1[r][i] as i32 * x[i];
        }
        let v = acc >> 8;
        h[r] = if v < 0 {
            0
        } else if v > 127 {
            127
        } else {
            v
        };
    }

    let mut out = [0u8; 8];
    for r in 0..8 {
        let mut acc = model.b2[r];
        for i in 0..8 {
            acc += model.w2[r][i] as i32 * h[i];
        }
        out[r] = clamp_s8(acc >> 8) as u8;
    }
    out
}

/// Seed for the model of `epoch`.
///
/// Rule (implementation.md section 5): for epoch 0 the caller passes the
/// genesis block hash; for epoch > 0 the caller passes the last block hash
/// of the previous epoch. In both cases the seed is `sha256(chain_tip_hash)`.
/// `epoch` is accepted for signature compatibility; the computation does not
/// depend on it beyond the caller's choice of which hash to pass.
pub fn epoch_seed(tip_hash: &[u8; 32], _epoch: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tip_hash);
    h.finalize().into()
}

/// Hex digest of the puzzle output for one candidate (header, nonce).
///
/// `puzzle_input = sha256(prev_hash_bytes || merkle_root_bytes ||
/// timestamp_le64 || nonce_le64)`; first 16 bytes feed the model;
/// `digest = sha256(model_forward(input))`. `prev_hash` and `merkle_root`
/// are 64-char hex strings. `timestamp`/`nonce` are unsigned 64-bit.
///
/// Malformed hex can never pass PoW: undecodable input is treated as empty
/// bytes (fail-closed) instead of panicking, so a bad block field is simply
/// rejected by `check_pow`. Callers pass validated block fields.
pub fn puzzle_digest(
    prev_hash: &str,
    merkle_root: &str,
    timestamp: u64,
    nonce: u64,
    model: &Model,
) -> String {
    hex::encode(puzzle_digest_bytes(prev_hash, merkle_root, timestamp, nonce, model))
}

fn puzzle_digest_bytes(
    prev_hash: &str,
    merkle_root: &str,
    timestamp: u64,
    nonce: u64,
    model: &Model,
) -> [u8; 32] {
    let mut data = Vec::with_capacity(80);
    // Fail-closed on malformed hex (see puzzle_digest).
    data.extend_from_slice(&hex::decode(prev_hash).unwrap_or_default());
    data.extend_from_slice(&hex::decode(merkle_root).unwrap_or_default());
    data.extend_from_slice(&timestamp.to_le_bytes());
    data.extend_from_slice(&nonce.to_le_bytes());
    let puzzle_input = Sha256::digest(&data);
    let inp: &[u8; 16] = puzzle_input[..16].try_into().unwrap();
    let out = model_forward(model, inp);
    Sha256::digest(out).into()
}

/// Recompute the puzzle digest from the header and test the target.
///
/// Valid iff `int(digest, 16) < 2 ** (256 - target_bits)`; `target_bits
/// <= 0` accepts everything, `target_bits >= 256` requires an all-zero
/// digest. Comparing against `2 ** (256 - target_bits)` is equivalent to
/// requiring the first `target_bits` bits of the digest to be zero.
pub fn check_pow(
    prev_hash: &str,
    merkle_root: &str,
    timestamp: u64,
    nonce: u64,
    target_bits: i64,
    model: &Model,
) -> bool {
    if target_bits <= 0 {
        return true; // target 2**256: every digest is below it
    }
    let digest = puzzle_digest_bytes(prev_hash, merkle_root, timestamp, nonce, model);
    if target_bits >= 256 {
        return digest.iter().all(|&b| b == 0); // target <= 1: only zero passes
    }
    let bits = target_bits as usize;
    let full_bytes = bits / 8;
    let rem = bits % 8;
    if digest[..full_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    if rem > 0 && digest[full_bytes] >> (8 - rem) != 0 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    // ---- vectors.json: model -------------------------------------------
    // seed_a = sha256("epoch-0-genesis"), seed_b = sha256("epoch-1").
    const SEED_A_HEX: &str = "6de40f88755cccd47ff3e5ba2ea978b2b8cdf0e74a6527e8cfa062ae0da1f065";
    const SEED_B_HEX: &str = "ae620b593ca8184b56242f81805a0c3bbc916d0065cc274327f7bb0c01ace3e1";

    fn seed_a() -> [u8; 32] {
        hex::decode(SEED_A_HEX).unwrap().try_into().unwrap()
    }

    fn seed_b() -> [u8; 32] {
        hex::decode(SEED_B_HEX).unwrap().try_into().unwrap()
    }

    fn model_a() -> Model {
        derive_model(&seed_a())
    }

    fn model_b() -> Model {
        derive_model(&seed_b())
    }

    #[test]
    fn seeds_match_sha256_of_labels() {
        assert_eq!(
            hex::encode(Sha256::digest(b"epoch-0-genesis")),
            SEED_A_HEX
        );
        assert_eq!(hex::encode(Sha256::digest(b"epoch-1")), SEED_B_HEX);
    }

    #[test]
    fn derive_model_weights_match_vectors() {
        let m = model_a();
        assert_eq!(&m.w1[0][..4], &[104, 60, -106, -77]);
        assert_eq!(
            m.b1,
            [15089, 2261, -4019, 30855, -19450, -24201, 26778, 2495]
        );
        assert_eq!(&m.w2[0][..4], &[52, -1, 98, 122]);
        assert_eq!(
            m.b2,
            [-759, 20489, -22695, 27758, 6700, 31811, 2840, -439]
        );
        // seed_b differs (vectors.json W1_b_differs = m_b.W1[0][:4]).
        assert_eq!(&model_b().w1[0][..4], &[-18, -71, -22, 3]);
        // Biases are the >>16 effective values, in range +/-32767.
        assert!(m.b1.iter().all(|&b| (-32768..=32767).contains(&b)));
        assert!(m.b2.iter().all(|&b| (-32768..=32767).contains(&b)));
        // Weights are int8.
        assert!(m.w1.iter().flatten().all(|&v| (-128..=127).contains(&v)));
        assert!(m.w2.iter().flatten().all(|&v| (-128..=127).contains(&v)));
    }

    #[test]
    fn derive_model_deterministic_and_seed_sensitive() {
        assert_eq!(model_a(), model_a());
        assert_ne!(model_a(), model_b());
    }

    #[test]
    fn forward_matches_vectors() {
        let m_a = model_a();
        let m_b = model_b();
        let range16: [u8; 16] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            hex::encode(model_forward(&m_a, &range16)),
            "6cf5e954245312f7"
        );
        assert_eq!(
            hex::encode(model_forward(&m_a, &[255u8; 16])),
            "73f1ef5f165a11f3"
        );
        assert_eq!(
            hex::encode(model_forward(&m_a, &[0u8; 16])),
            "71f2ee5e175910f4"
        );
        assert_eq!(
            hex::encode(model_forward(&m_b, &range16)),
            "72468c4e1a7fb396"
        );
    }

    #[test]
    fn forward_is_input_sensitive() {
        // The property mining depends on: the >>16 bias scale must give many
        // distinct outputs over random inputs (the literal full-range int32
        // bias gives exactly 1). Deterministic xorshift PRNG, no dev-deps.
        let m = model_a();
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut outs = std::collections::HashSet::new();
        for _ in 0..200 {
            let mut inp = [0u8; 16];
            for b in inp.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state >> 32) as u8;
            }
            outs.insert(model_forward(&m, &inp));
        }
        assert!(
            outs.len() >= 50,
            "only {} distinct outputs / 200 inputs",
            outs.len()
        );
    }

    #[test]
    fn puzzle_digest_matches_vectors() {
        let m = model_a();
        assert_eq!(
            puzzle_digest(&"00".repeat(32), &"11".repeat(32), 1796000000, 0, &m),
            "ae14a9d5c35383c993457c1d9f90d542f0d1dae2c84ef9ca198fd04d6fc904fd"
        );
        assert_eq!(
            puzzle_digest(&"00".repeat(32), &"11".repeat(32), 1796000000, 1, &m),
            "0ab894f79433bf9f73ede7216ef7cf3f359e9b606ebce17ef2b5ef59a61a7965"
        );
    }

    #[test]
    fn epoch_seed_matches_vectors() {
        assert_eq!(
            hex::encode(epoch_seed(&[0u8; 32], 0)),
            "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
        // epoch_seed is sha256(tip) regardless of the epoch argument.
        assert_eq!(
            epoch_seed(&[0u8; 32], 0),
            epoch_seed(&[0u8; 32], 7)
        );
        let expected: [u8; 32] = Sha256::digest([0u8; 32]).into();
        assert_eq!(epoch_seed(&[0u8; 32], 0), expected);
    }

    #[test]
    fn check_pow_edge_cases_match_vectors() {
        let m = model_a();
        let prev = "00".repeat(32);
        let root = "11".repeat(32);
        // vectors.json: bits 0 accepts, bits 256 rejects (nonzero digest).
        assert!(check_pow(&prev, &root, 1796000000, 0, 0, &m));
        assert!(!check_pow(&prev, &root, 1796000000, 0, 256, &m));
        // Negative bits accept everything; huge bits need a zero digest.
        assert!(check_pow(&prev, &root, 1796000000, 0, -5, &m));
        assert!(!check_pow(&prev, &root, 1796000000, 0, 1000, &m));
        // The nonce-0 digest ae14a9d5... starts 0xae = 1010_1110: zero
        // leading zero bits, so it fails bits>=1. The nonce-1 digest
        // 0ab894f7... starts 0x0a = 0000_1010: exactly 4 leading zero
        // bits, so it passes bits<=4 and fails bits>=5.
        assert!(!check_pow(&prev, &root, 1796000000, 0, 1, &m));
        assert!(check_pow(&prev, &root, 1796000000, 1, 4, &m));
        assert!(!check_pow(&prev, &root, 1796000000, 1, 5, &m));
    }

    // ---- vectors.json: real_blocks_m1 ----------------------------------
    // DIFF_WINDOW (testnet) = 20, so epoch = height // 20 and the seed
    // input is the genesis hash (epoch 0) or the hash of the last block
    // of the previous epoch (block 99's hash for epoch 5). Block 99's
    // hash was taken from the Python-computed chain (see gen_vectors.py);
    // block 100's prev_hash in vectors.json is the same value.
    const GENESIS_HASH_HEX: &str =
        "b00d45b3720f69c3fc74b37228ff60c7185e59d5ed44287830de7c4b5cd6c0a8";
    const BLOCK99_HASH_HEX: &str =
        "2effe47350e72641b278d43697ca37d25933134abb12cafccb57093e86f439d3";

    fn hash_bytes(hex_str: &str) -> [u8; 32] {
        hex::decode(hex_str).unwrap().try_into().unwrap()
    }

    #[test]
    fn real_block_1_puzzle_digest_and_pow() {
        let model = derive_model(&epoch_seed(&hash_bytes(GENESIS_HASH_HEX), 0));
        let digest = puzzle_digest(
            GENESIS_HASH_HEX,
            "8323edeb97e99d202f2b064b411fed5b4c2a4876599dbf8420fec2cc488ab333",
            1796690209,
            7509,
            &model,
        );
        assert_eq!(
            digest,
            "00034e3665641f27a8014e0cd582eac7826624660313bb649c39b4f9f7148b01"
        );
        assert!(check_pow(
            GENESIS_HASH_HEX,
            "8323edeb97e99d202f2b064b411fed5b4c2a4876599dbf8420fec2cc488ab333",
            1796690209,
            7509,
            12,
            &model
        ));
    }

    #[test]
    fn real_block_100_puzzle_digest_and_pow() {
        let model = derive_model(&epoch_seed(&hash_bytes(BLOCK99_HASH_HEX), 5));
        let digest = puzzle_digest(
            BLOCK99_HASH_HEX,
            "a4d4c365ba52cf8a7057f88a5ae190e12ff530c5b29dcc77860cbf1a667eeb98",
            1796690220,
            2096,
            &model,
        );
        assert_eq!(
            digest,
            "00657042d0e7ca27e4cf1a92c346617ac658e0af2b5b9007c1de7e7470f6b9b3"
        );
        assert!(check_pow(
            BLOCK99_HASH_HEX,
            "a4d4c365ba52cf8a7057f88a5ae190e12ff530c5b29dcc77860cbf1a667eeb98",
            1796690220,
            2096,
            9,
            &model
        ));
    }

    #[test]
    fn real_block_101_puzzle_digest_and_pow() {
        // Same epoch (5) as block 100, so the same model.
        let model = derive_model(&epoch_seed(&hash_bytes(BLOCK99_HASH_HEX), 5));
        let digest = puzzle_digest(
            "1270dad7ac068814bc691552dd0ec5dc21c98f7244d0e27b328ca3be0f7ce156",
            "b9124bc8d6d753ad9037db61dd2f850b81f7e1d291b0dddf94e669049bf66bb5",
            1796690220,
            382,
            &model,
        );
        assert_eq!(
            digest,
            "007afa8bb1a0e4384ceb43cfd10b7536e59d6ed88439b1f4dc73cdd6c36ee8f1"
        );
        assert!(check_pow(
            "1270dad7ac068814bc691552dd0ec5dc21c98f7244d0e27b328ca3be0f7ce156",
            "b9124bc8d6d753ad9037db61dd2f850b81f7e1d291b0dddf94e669049bf66bb5",
            1796690220,
            382,
            9,
            &model
        ));
    }
}
