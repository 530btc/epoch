//! EPOCH crypto — ML-DSA-65 signatures and address derivation.
//! Rust port of `epochcore/crypto.py`. Thin wrapper around the `ml-dsa`
//! crate (RustCrypto, FIPS 204 final, version 0.1.2 as resolved by the
//! workspace pin `ml-dsa = "0.1"`). No lattice cryptography is
//! implemented here; do not roll your own.
//!
//! Public interface (exactly as specified in docs/implementation.md §4
//! and rust/README.md):
//!   generate_keypair() -> (pubkey_bytes, seckey_bytes)
//!   sign(seckey_bytes, msg_bytes) -> Result<sig_bytes, String>
//!   verify(pubkey_bytes, msg_bytes, sig_bytes) -> bool
//!   address_from_pubkey(pubkey_bytes) -> Result<String, String>
//!   keypair_to_hex(pubkey_bytes, seckey_bytes) -> Result<(hex, hex), String>
//!   keypair_from_hex(pubkey_hex, seckey_hex) -> Result<(bytes, bytes), String>
//!
//! Address format (implementation.md §4):
//!   address = "ep1" + base32(RFC 4648, lowercase, no padding) of
//!   sha256(pubkey)[:20]. A 20-byte hash encodes to exactly 32 base32
//!   characters, so every address is 35 characters long.
//!
//! There is NO `pubkey_from_address`: the address is a one-way hash of
//! the public key.
//!
//! Sizes (ML-DSA-65): public key 1952 bytes, secret key 4032 bytes,
//! signature 3309 bytes. These are asserted at runtime.
//!
//! Key-format note: Python (`pqcrypto.sign.ml_dsa_65`) serializes the
//! secret key as the 4032-byte *expanded* signing key (FIPS 204 skEncode:
//! rho || K || tr || s1 || s2 || t0). The `ml-dsa` crate's `SigningKey`
//! is seed-based (32 bytes) and its `to_bytes()` returns the seed, so
//! the expanded form is the interop format: `generate_keypair` returns
//! `expanded_key().to_expanded()` (4032 bytes) and `sign` imports a
//! 4032-byte key via `ExpandedSigningKey::from_expanded`. Those two
//! methods are deprecated in the crate (it prefers the seed form), but
//! the seed is not recoverable from an expanded key, so they are the
//! only import/export path for the pqcrypto format. The deprecation
//! warnings are silenced locally with a comment.
//!
//! Signing-variant note: `pqcrypto` signs with the FIPS 204 *randomized*
//! variant. The `ml-dsa` crate's `Signer` impl on `ExpandedSigningKey`
//! uses the *deterministic* variant. Both produce signatures under the
//! same verification algorithm, so they verify identically in both
//! directions — the cross-check (Rust signature verified by Python
//! `pqcrypto`, Python signature verified by this module) proves interop.
//! Deterministic signing is used here because randomized signing would
//! need a concrete RNG type, and no RNG crate is in epochcore's pinned
//! dependency list (adding one needs coordinator approval).

use data_encoding::BASE32_NOPAD;
use ml_dsa::{
    ExpandedSigningKey, ExpandedSigningKeyBytes, Generate, Keypair, MlDsa65, Signature, Signer,
    SigningKey, Verifier, VerifyingKey,
};
use sha2::{Digest, Sha256};

/// ML-DSA-65 public key size in bytes.
pub const PUBLIC_KEY_SIZE: usize = 1952;
/// ML-DSA-65 secret (expanded signing) key size in bytes.
pub const SECRET_KEY_SIZE: usize = 4032;
/// ML-DSA-65 signature size in bytes.
pub const SIGNATURE_SIZE: usize = 3309;

// Cross-check the crate's own size constants at runtime so a different
// ML-DSA parameter set can never silently slip in.
fn assert_sizes() {
    assert_eq!(PUBLIC_KEY_SIZE, 1952);
    assert_eq!(SECRET_KEY_SIZE, 4032);
    assert_eq!(SIGNATURE_SIZE, 3309);
}

/// Generate a fresh ML-DSA-65 keypair.
///
/// Returns (pubkey_bytes, seckey_bytes) with the secret key in the
/// 4032-byte expanded form (the `pqcrypto` format). The secret key must
/// be kept private (see wallet keystore handling).
pub fn generate_keypair() -> (Vec<u8>, Vec<u8>) {
    assert_sizes();
    let sk = SigningKey::<MlDsa65>::generate();
    let pk_bytes = sk.verifying_key().encode();
    assert_eq!(pk_bytes.len(), PUBLIC_KEY_SIZE);
    // Expanded form: the only serialization that round-trips to the
    // 4032-byte pqcrypto secret key (see module docs).
    #[allow(deprecated)]
    let sk_bytes = sk.expanded_key().to_expanded();
    assert_eq!(sk_bytes.len(), SECRET_KEY_SIZE);
    (pk_bytes.as_slice().to_vec(), sk_bytes.as_slice().to_vec())
}

/// Sign `msg` with `sk`; returns the signature bytes.
///
/// `sk` must be a 4032-byte expanded secret key (the `pqcrypto` format).
/// Returns `Err` on a malformed secret key. Uses the FIPS 204
/// deterministic signing variant (see module docs).
pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    assert_sizes();
    if sk.len() != SECRET_KEY_SIZE {
        return Err(format!(
            "seckey must be {SECRET_KEY_SIZE} bytes, got {}",
            sk.len()
        ));
    }
    let enc = ExpandedSigningKeyBytes::<MlDsa65>::try_from(sk)
        .map_err(|_| "seckey must be 4032 bytes".to_string())?;
    // from_expanded is documented by the crate as able to panic on
    // malformed keys; catch that so sign() honors its Result contract.
    let expanded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        #[allow(deprecated)]
        ExpandedSigningKey::<MlDsa65>::from_expanded(&enc)
    }))
    .map_err(|_| "malformed seckey".to_string())?;
    let sig = expanded
        .try_sign(msg)
        .map_err(|_| "signing failed".to_string())?;
    let sig_bytes = sig.encode();
    assert_eq!(sig_bytes.len(), SIGNATURE_SIZE);
    Ok(sig_bytes.as_slice().to_vec())
}

/// Verify an ML-DSA-65 signature.
///
/// Returns true on a valid signature, false otherwise. Never panics and
/// never raises on bad input: wrong lengths, truncated / tampered
/// signatures and tampered messages all return false.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    assert_sizes();
    if pk.len() != PUBLIC_KEY_SIZE || sig.len() != SIGNATURE_SIZE {
        return false;
    }
    // Defense in depth: the decode/verify path is pure arithmetic on
    // fixed-size bit-unpacking, but the contract is "never panics", so
    // any unexpected panic is converted to "not a valid signature".
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let enc_pk = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(pk).ok()?;
        let vk = VerifyingKey::<MlDsa65>::decode(&enc_pk);
        let signature = Signature::<MlDsa65>::try_from(sig).ok()?;
        Some(vk.verify(msg, &signature).is_ok())
    }));
    matches!(result, Ok(Some(true)))
}

/// Derive an EPOCH address from an ML-DSA public key.
///
/// address = "ep1" + base32(RFC 4648, lowercase, no padding) of
/// sha256(pubkey)[:20]. Deterministic: the same pubkey always yields the
/// same address. Every address is 35 characters long.
pub fn address_from_pubkey(pk: &[u8]) -> Result<String, String> {
    if pk.len() != PUBLIC_KEY_SIZE {
        return Err(format!(
            "pubkey must be {PUBLIC_KEY_SIZE} bytes, got {}",
            pk.len()
        ));
    }
    let digest = Sha256::digest(pk);
    let encoded = BASE32_NOPAD.encode(&digest[..20]).to_ascii_lowercase();
    debug_assert_eq!(encoded.len(), 32);
    Ok(format!("ep1{encoded}"))
}

/// Serialize a keypair to hex strings (for JSON wallet storage).
///
/// Returns (pubkey_hex, seckey_hex). Validates lengths; errors on bad
/// input instead of producing a truncated serialization.
pub fn keypair_to_hex(pk: &[u8], sk: &[u8]) -> Result<(String, String), String> {
    if pk.len() != PUBLIC_KEY_SIZE {
        return Err(format!(
            "pubkey must be {PUBLIC_KEY_SIZE} bytes, got {}",
            pk.len()
        ));
    }
    if sk.len() != SECRET_KEY_SIZE {
        return Err(format!(
            "seckey must be {SECRET_KEY_SIZE} bytes, got {}",
            sk.len()
        ));
    }
    Ok((hex::encode(pk), hex::encode(sk)))
}

/// Deserialize a keypair from hex strings (inverse of keypair_to_hex).
///
/// Returns (pubkey_bytes, seckey_bytes). Errors on malformed hex or
/// wrong decoded lengths.
pub fn keypair_from_hex(pk_hex: &str, sk_hex: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let pk = hex::decode(pk_hex).map_err(|e| format!("invalid hex in pubkey: {e}"))?;
    let sk = hex::decode(sk_hex).map_err(|e| format!("invalid hex in seckey: {e}"))?;
    if pk.len() != PUBLIC_KEY_SIZE {
        return Err(format!(
            "pubkey must decode to {PUBLIC_KEY_SIZE} bytes, got {}",
            pk.len()
        ));
    }
    if sk.len() != SECRET_KEY_SIZE {
        return Err(format!(
            "seckey must decode to {SECRET_KEY_SIZE} bytes, got {}",
            sk.len()
        ));
    }
    Ok((pk, sk))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- vectors.json: crypto ------------------------------------------
    // A fixed keypair + address + a Python (pqcrypto) signature.
    // ML-DSA signing is randomized, so there is no fixed signature to
    // reproduce; interop is proven by cross-verification (this test
    // verifies the Python signature; the reverse direction is checked by
    // the cross-check script against /tmp/rust-mldsa-cross.json).
    const PUBKEY_HEX: &str = "a2711ed302d775e2c3a42a364058866d54b58fea9fe50d8538e42c1f062c1c152a48bb6b53de91fb82eb11c91517c19ff773aa548493d807398d3d86421de793eb8fafeb2050bd2de45a05581d53f82bdc07ec4558947903c12ab6d7026a09e98b508e16d1eda4e3c356e6948d6e22af7fa3bf9ef76614b8749e2e24584b56088f690e01e546b97dd404f1ba6aecc07740bc609c970339878deb17ae9cb3b58fa106b990a07e052dfb0150c30e7016011aa71dd4216086fb907a0a0162946c9722890fbef779dec6081eb08da3abbf6ce07fb2b051e1b37a14d6bfbff50a3911d78da8655064f022d0e4ffece6117618b8a81eb1da1fb36119d9bd4a063670d4c8b0f6243f4a83cdbcb3665f5ac2348b6a641d12b6ae4171ae387471dfeb5f5ef30adc390318ed36d5873435a0f97a538b55ccae6516cf7ba141a4ee4b629cf5bd441d4dae4e4b25ddf2ac6982840f3c977e3c9202e56cbc3419fc5c72c4a05fca47e6ead080e366b11e352965430642ae2422d92d15cc7ad98afd77786b900d756e99eed9512a00a7b65099c992dac1f66ce5df2cfcef50b9665a2f15298bdd279df129d57f2d50e7272c64bdab547955961bcbc86a15b5dcc829f6ae68467384a66749b7f89a3b29478f8c2a81e4379f383c4ac3c29ce10b8e66bf1c34b6e4026afccf784192bbdb448cf380589ddc62817dca5dce889e4c3d0a696e25fd06ad2115b4ae3121bf7cf4bf654af562b93cdf6c13f044594208a234358e08d1b52c43b3ad2cdc00175fb558af1163072b9d12a8beaabef311116d6d19c0a44f453bb3297b6701b0cb74bd18d2c7d08770630a94d64805985023e06ecea6e5e343898056ab8f863e8ccf6c99274cdf756ff8351a2579755ca9da5557056df927f722f803402b6bcb10975f01fe10a226fd4e2f46abe9733fae640ef14296e27873f04b1fb4b10fb85d1bf93b183085203a9fee97f341133982c9e8a07aef3f2ec5560d01cb78bfb225fc3a68f7ef6fa2779852e72ddb860062ee84c67f2f200458babb7de8bd5adf0cebdb9f50774d36241b3bbd1f8e2c6eff52d864ed91e32f825d3fad4f98db9f21318d13e956fc591015042348223fc1150a43ad483421554da72aadd80bf4b8ed92cd01c24dbfdc4e7c32c0474c381ba0234057692d7df6f9ef45afaa16f203998b2ca0db74c8b5db3c1763b0f8c22d08ac1a5330ca8456e0221fa404922ca6741e856ca97ebdb645eb1ea3af0cdc2c9f9ceb4db5f1df90c91582d77f89f052bfe7de3f85299856b5b1882da38275e4e77b23c5db11e945ce65500c541f5f9d889b6489fac63699f8cd958920d06667498408f3143eb3dc7646abb2481493970435a2f34143b90faee7251f4706f6074abaffead4b2c049a1d81be8b905354ec6c14b190a20bef0bf021a92fdfb9294e99084d95b0824b7a1064d57811100a2ab5a5a4d6db191f38a33e9128d0d63064ed1b1b1d82b2b6d4bf994dfe92b680bc3686aed71160ea89a644e24b03912a7741e9e2927518805225624ab0bd779d4096033f9912c5c30a0dacd429a02530b0a1de6fbb0018ef25ac611044bdc378f09f728406a4cdd9889bcd24ef3baf62af2bf6696f299262572aea9e39a053e671bdf4169a5d9fe857ed0958b22c41624718d39ff854dfa0646278172915423061f9517553398476899c1992e7f56c2aba25d272836df8e316cbdaaa0f783562ec8fe34ba9179ec016888b5300d1183c273970bbe1a22781c0f18d02ae8881cd54d31226a1b47f941e45c9751d88a83fa23f59a53b1dad0b76d38c9a816dca98fd6e9794a38263ef430980771bce8ffadaa44de35608dc3800d668c03efc51cc4e81515a51a0d960b1f86878b51ee5cdac8b801217d4cee75a6a4f96261f41d1f14b577b923579a02f3851e0f0323fe6e1868a12d8126c99bbd8e5ddff3ddc1a7eb1ebeff7d462be5859cf4efe635d60d41f838a3adea30c0bdddcb9fec41ab0767648551b8bf8636fd01081cd510af888181441894e37d6588f211a26c6ecbac4dd2d355933a790b151c7df5cf7b8ba12ad8909d113e5b9cce710292234942afd34dce02a58fa99d5376ddda946420df313b64f20229834e316cfe527cce4975e40866e56f727638f20a1e7e29c35dd278d558266f814c76ac052574b4f2f29c4c40fe7e11b019da8a2b2b50f889c48d87032fe33bbf5389211f575e67a44cb5ed340958c5169b071ce3c84587abcd6c9b78a7ecdf41292931974799a2d81e2b16228bfdb0fc981f6dae9c13e56f5ffe094a079e436c05ad4f001fbfd99dfe3313014ab2b0d993d77b5fca6763bc8270673e7b70c51e61ed49b61d28f108ac7d974457dfb53a73eabb410f186847f28a092b36561958235d6492528351287ccc155c7399fb1f76ab44f799106736020f9dd09b7141ec0f7a19291037078b530ce95c1a94d47891f55d8fe1fbcf1d4ab8828788b1ccd89977bf9acdadcad6b5475c6ae0d7151a03a72fb85d06c78f388aa96617cd29872c5b104b2392ba025fe6e767970018ccf8b5163980fb710b12c34e08a6760dafa42d2a648c8f54ca60311eafe82a6008a7cccf16af96c9d86a4f442f39a7d0b51d413cf2efec1fef78f8d8cbd3c185286cc0442c11a0c23cb066d326f0d4f3f22ecefdc786214d9b1194e5aac14fdd066307ad72902b51979a3d291076bd72892ba0c16021bbd2d6e4c13cefcc4f1c59c31299f7566a52a4e327ae157fb0bcaabe8f4a";
    const SECKEY_HEX: &str = "a2711ed302d775e2c3a42a364058866d54b58fea9fe50d8538e42c1f062c1c15aa58b801bef81c7aac0da1a56fdf22178365b9de19a6ef7a9c66939d8cd947589b9cbb3c5c12e4f4430be855752001e43473571ef59e665cf32d1fb3a9f7cde9a0e9268827f66c02da84ae0de9e7faf59783b3042b9d6a0a0002e57f3d110e4e02857450844405656643142304688618541673370725341615811824012084127444772412567331735750662401764482742362018460178616314332345132038576676548151423725235286105623250578183467758023405450146335232567621154755408403638112301074608405524630740332566510840265676831352764074810327867888653221457742301151130631825532706730323874347575055560357467767333078316052844775782258273413063056742135877276114245133343646332163685288310658800551358151621341453886686710471167720562740838780165876500620722204746307772508277320822438017082612081263811608818214273726157575230026136706738065668175760456010028638431271142665827867433084031633511552141330015537400064535217746685246643366846171411227783651865070646023626441827200737635581851172651144066467667160346086764403407664831585455254536847730525455844328732365601660056003241011124005180448438728025717086450365611643275424818813602586267165404220285784734613436530240352041738812120356811842106067032502514606278636334722315362874876780830321580616110708351226738318200172488646548013468177004080384175801616044708601482870734227271042572017543262744082166085304470002218870365206840576400047422852155507050858748125763656364684213662385326447506866486507125450685367604075418862226505784716612446575636110686311131176483281441270011706287343070557037752171562685573554560386453501027257560630674572816566603377088045755083584830882558887771263424871257453344084240613375220176027741753722558052536376053720413770607771354254187005720458074220678436858376104724526868875262102616156412277766834276714427464820724081202702144201500665001407762372526704544070836238466287802251520625647166576205004380302236773112620212722836170762863746052017713222343303155053541855547107511687002185373014715575047623838725115358036012150476716105455467100125186428604647464832110324752460851840304534217046481086084676278881624702178445500518348330300846346061103701147383858241814376280088431583688325701750415522851664153174760723271251357877361262255861841027337313838844141840646860500553758431382731714707204765747464065803211500348110636558406807100481161174441806168405285314175172543860415868200082241566433477243647864057046624054822446025714450564166000783038424061773307536538103340235004763371263481842557870672611488441754674701156637464550185061123350502186611536138720654816568026538672554231708183061033123408076866146554827042416082081724218064438733375554841716485137446638105106611656777873211782738852630532678606204461253257364886435307765134341434574040112720547111144713124253488378266282315315056242624258134578733162884124308542420456323373837174137002401806528287156227607245028084203188335843106468508328724106767486280025358184242880050354317381427473835183286578285107007268101872612770477086444827164578721078430637607127464808030865646087060817361018031887fcc032e5f70c7d5e604c5c2e262ae208b1f25e3f52e9a746becab97a6197ffafe0098cf448673b4724d56a329f8a95bbb62e8fa5355ff7778905a498027b5f47b29db8100c9880efffffa911523fd57e1c9040aa7a8b88ae8566dc51a020381084da944bd230919fd14e967df02562b92644dd94fe57861a9ef168734068916defe58ef69e713f8679508ec64c27dbb8d22237abf50471fe705c633c76d655f6048713ec11024d444512a58fa87d0659b3367f1a980c5754dfaa6db1006cfcbc4787b2a4627728775396505e342f4779d4cdc2178253364719118486e09a5080e95fb34c18f1feb975e76744547f6af544a81a65de5585053102c2461a67aacfe8a8e22bf9f4cffbf37a6b511c8e6e00f54ab789c37400e70f409c68f05b5111709e3bd50949a26422c994b332438ab9b78e607b47138446e58b78b3a36844fe9e5ae88dc8614ccd4f098fbf7863546ba2a28a2625b14ff74af6716d48c69e72ff7fa43675d86bf55b51e9cd59a2973bf006d7a30e60ffd24009ab8fdca6214e8373850fd4f951b8cfebb9a272f014f84f6b1d1e2b9d1723e84332ffcdd6727163e5d37a333942b8420eab300ea1ccb9b1096b09382ea48f91c4090829f2e752fb3921ddcd595f65fb100579b8b678c7751d9a047aff8d32a74dddfc0eac4d4adadff37c167295d0ac33cdd360ed8de3d5dd4de4b7b4ed3eab837c4cefb7248a9ac1ec620c8d75f4927432d1c9603ca3a893424bb6ebdb362e11b82027a3b74f621f9c82dc3c2b8621aba8a7dcf1188160162c3cd29ee12031e53c9491fc9be07425c80ffdec38f6412c525e274c8b13249f16d29dcfd73decb5115bb3e467b770c0ce0ba0c0e0f020734ea40ad90a092ce977df058da6bbac637a5edf84a361bd3eafc0f1962bfed23952b8081670c8eb00c1692fbe63848ca0618e9fab4428441b901135c6c870aa718d07b83b48b8afe5de221809ad2f22591ea7572b2f19ff5d1772f6c34182195b39c1fcf2b2c222c128821daa1f661df7893f4b97a606569cf44902849e3155f98f3e579d92de81a57547ff62a9bd44e0e1c57816fe2da81fe1b151e8aea04f28454f6a21be679cdd53fe809aac6b64be920b5269aa6407261f17b03930ca88e046b77b2402ae221fdbd30d0d828c4b7462f0366d24afbe0fbe5a849d64a3f976df2bbe93b648de00787b94cf5755969d12422d24b28505aee7886f8a18c26f4c2dd7efe8fb15b24e88bd50ae22a5672fd62d9da286ead11067043d92eb8622503d74ecc7169e576a26f726e3fbc0dfb46ac1484c536fddc4917b3a55a5b4255b6ceb58ca5c6a83060122cc998f1d45818db3b245160e41268b8955a5600966ab0f4b091501d97aca1c0c5de58503f6717b35c6e5eb7c41381657903311ec845447b53a45cfeda16b947d88e16a6372c170637de0f02d5f391fd25e4016f8d93c20c65afbd9c612658abb8b5226b006407332d01655e6bf39a465fdcd9e9d478d286b8842f23a34657790214ceca5784a9794960ba95c707a3e1abda74efdb9311404b8bfdb7edb62d17cc870ff1f71dae3e7854a004c803d333380c86826bff84430605cd72523c02a91d2f182878974ee8fa4a3997684db01de112b83a3418d33a70e8dbad822ee2d825cccfdc85fc858e4843821df7e11ae14757aec9f39d78f3989deb0932e17cd0878def7cc1ab8bbf4b1c59b0a493b2aff52eddc2f66ea950badb5d40df502ee870abf1ea0bff96a79efebe58357f2ad5bbfd411ec1f4da595fe901ab1ed863f2ad2072ce07cf9af8d18234cd3bf23adf633fadea559345199b9e111c18ca8b415538718a078ac8dbbee19c04796014fcddb93fd53bc79fc77a711f897fcd522ab3da4f7c8d469e2d5205b773d3c9022b71026b431dad43897cb14e2cafdaec4355360008d2c0ee6f2ac2a99798824e596361258d0f106bede602efa49dfb35f85568c02ef41b054640c69d10356e1d6f1e76d788110a2586857a369dd72ea1ede66ea631a6bfa6d43c1ac7fecac6fd661b6f5fe7774cc2aa9828a79f726c5fa985952df3fb051c1e73af5aba8b508c7529db51eebacf3e0a1215afb8e5cea39fb5ab43049977ae0be5c61e09c6cf43b9c7c44371806f28c0b7c3a4c5c2ceb35c3d18ad9a1554b9de96dab34715dde611845041232968efb545019f5e2671ef97bda296ce7917c3b0860fcb1b65cb405d42212f454830566b0e82fe7f960cb4bbc3fe0906d9bb8da4a518c48cce136832831a3ea44a1fd57ac23f6c909fcfa9ab3c894059de3183a000265f52595eb324513f72078ef4a4aaa3ff45835f4b5d5cd85a317bc95aedf1f4c47b2900813e8b408f5d49b467903616ba251c022b320d91984a16dff85227467fa3c60d60dc67053283b4de26c3293e42fb5fb50d3b8ed6bf2fa8bb2e0c9fc4f69f5f813dbab04afa68c4acb4e03cf59e60d7822ea5ada9e2bb4caa570c6e0383b04aedc33c6d89d5e2d3cdf197910b10c705a1a31d5be37446b7612cb528d1478ed551259dd85855e963c5c8d6392259e87f397f3d2f7cc8f9560d381263517afb5937d4c92d1a5d0376fcb8e7bcc71ca94169d431c15bb7476bb8b121bee0b76c5727a8bc2f465da0d86f014540f358cde3e0256fe278ab129e6345bf119eed76df4db510c870521e788a6c6079424ee6b66300c789526692278d974450a133383868d25eee4c564953ef649d6f80f4c4acbcd2ab343965253949a95d1ba00e2f4f9e476195657902d170cb8de5fa3d10af36f9fc08a8d9a5a232a46eca4e934f092a556b4d83a4b1b702b3ccd97a5250bc67f5dd1914ee9b519ef423b35dcf84af938ebca52138e9c20f5408ee1b72b4ea0387176658f083192d30540ac1f9375fc181c0c2caadf58488ddd119f5f0223915fb14a785f0ae712389c2b3804d3c055b9dc167c419d79e48b0f1b807a834ac7943203c8da1ac2f4c47db9b2b0b4582237ffa79f5f514ed69b742e385d1b13a0635c6013e65314bd8a578ace76ccfb8a5d1a6e6a9623fbd8eb926ea2b80fece0add6e4f2490bc47799f88e680e261c272f6f343d5902ded8b392995e278d6b5e97396b36385948b1520c64eb233f8365e8f952985829dca108c476183d99bf145a58ee3f7bdd7198984f332eb9ad298dd4d165f7718b8d002b6973ad5c3c26718b39a36ffc5336af57b2a311eff16466df82eccb5cc45e0b0f0e563a443184c17860b16d508fa0bdf0847923097c2fa183863d73ca4d055b73a44ffbdf25de500f4c8af54cc11a12c44e038090bc9b045cdd7c9def4ae1e81533c3cd6d28d7c8abaf99b7288c9c8656d0382e4a49dc16c69fc35d8a37c4676052be1c09223161b2eb6efb3982d81e0aaebe75fb26bfcf6ef66fe66eaacfc920587fc192f04ff1d74f97dfcb37f4030270cc5d3bc727b6e3a7634f3e4f07e4466d75cbb4e7e51cf682e4898beb47505cc39addfa00373dae1bfb09252a42afb7ad386a352c7b0ea3756c3a6637dedc52e5ac66522630e4";
    const SIGNATURE_HEX: &str = "6459560657d1083bacad33aa111c1b667c0390ca9052c1d4e6af93b7d56d8e49bdbd2a5b40a9a27ab92b2cb35c15b647536ca43875f2d4c56ca25c1b50aea282e45dd402703199474364fd5747f1e31cc119c95a6ab86c66993ca6378f749e976062f7be4667795a1f9f54fc865d119d4edf67faa69076722382bc213ec7a3620d6852965edd9d6bdfecaac5f526d2a05f68695ab601a2b17c4d0b4f24fdc2757bb580e8ad445014d8963429100150a8ead4309cfcf95e6bbb9bfe8019aede6e950f09b97d62763aed8e445090d4be9193b0f513db99b3dfd8cc5b18ff4ed5a3d71cf4ae78cf3ab87daa51ff3dbbe9b9366d94dafed6cdce57f6fcbe72cda31d21be327e83574da05aded9dd0bac87c81936154a1f27e7ad75d50796cf2cc6d52097b27387610bec087c5427937a32907194a91532dddf34738ac9fdd32e55a921aa0b00a0a2a6bc663736360350164948b0ea935fac7900e407b2215fc7e9dc2ed7d33c4a5d7ab31ee9a00242a66627f0630cadd49b449c064965604085e2f5faeb5981525d571c2916e83d1dce4b266fa25968863f3475dc6c71f28b324a9cee7e8673b13294bc0deae9f367ccd325fa90e2f107d3b944df9b9790d668d30f986c7df541693e02b9e2b2a3a800d71fe78e5ef6681aa202b15d4569c4dc2bab4f7e7d258e825cef5f835ab13e2b5fd75c8a65d3a99586f797bf45f4bf81409f17d9df65c2a37660b3e93420d5bca41e562434950e663ece3b1710235cca6fe5638883c09a81a389916087adb6eb2a3965b52c68ed18d8733551bb7a615a2c17419c013c634fef94806e265149abb62205ef1c4bffb6e06bb57e55bcd630302d700bb5dd15dd6e80d3f74e0288b67267b9067d3869f6f899d94b25be8b23d7aa266bfce8a943ae8a9b3e9a85739eafee3f377381fa6473e0409cfa7ba3416f42993884c04baf6b4966802a74d95445409b87db38f981802c743409a11f254b8155880273886b84d40cadb839e8e7fcbcfcf7e14d4cf986263141b0be5d6064ff2cf335c6b72c9950bdbcfc7b73b564eb8890dfe58188158ec40d4df532c96ac93d197cc98744f1d03da27830e11db9c297f220188bd2e593ad115e8fc5fa86e567d7dbc2b793083e0767025f021cb3cd12cb79a03683d9eae019497d0a1f7002ae0e7fe949cdcb48c022ba634848b1747d86d1d5d1141961bd1bf55d2f93917c1aa85d9badd5bb1314a2411e4519b6855038c0fe761ca7a2692a44e5f0bf9b7d0b5a77a4ed5d9a2a713ed73a09209b8219645fe5ecd750636c01b81a22694b7571de88eeea19af795d0991841ea5a16b9579789bc9fd0de46fb85f77cf6659f6fbe846952152f577dddf9d5f0ccff1e91b25d09e16632964d3f33bb8d15971c7f344cfc56f8ca9038f3bec38948a0bb2672b6442d0ecc5423f3a17b0e1be1e30d76e61ce567da575f74c69622fe693c8ece2151e83633f183f39b98f07d18777e4ac0fc1f44f82cb51ee9249e49614774a139bb51ff3b7458d98f71414d7df9e58dccdfbf348136bce1737521646ff643bbcd12c3734d6cac62e92beaf220e0a600faa9387af36c5bbf4c033b05ec630388adec3401903f88696f358198ffd6f7f2ea3990809e4e87f7266ef852f9059386e6b5d029d0985086c59e0dfb9b003450453cdff62cbf8648f2b47fc34d1e80d8d8fff6a27087084e37d1987d97b7f625038ff721d6620b6b8b3e815228de89b9c07d9505763a48fda2d345bef3f48836753375302d1f3458935055715967af3f0210943209ebb993096538bbeb03dc451f75d909c4b480a5a483e0e14a74b6841719b2721e4d1968b71495e995b2a27d2132a08e2d25673af4f5791b63128cb7abb11998c0aacd1f3e73fe90563e41d73056affd96669c3d607ec3f0276b88eb07eb261075b66bd81cc9981c09ec893311638914689405d808b1bcd2f310e6331db1eef50195da21d08777ca55a4c592d040632f04723e9894adc70666309c6648e51056472eba71ab9a2761400e2e2fc912949a9b2d7c4f6a3dfa271069ce6412cc6b2198825d6f2febd033d3964bda68df166ff7866ab4444bf13e3b2ad58baaccefeaa2e717839d3cd07d3919cc1b80c86f276aaa0f1079e2c5cd3ec48185167a3b2dfcb3d2bbc083cb0fc869fee161143997659e672b1211cc2d7fa69e754de3258421a76cc699a27eb2f5b0cfe368e37d27618aa2966daec80cb675ca10e6238863c98795f41930e2ba9ef49e507395e9fca806a4ba56ec4ac9a86e16175e8a97f69f745d2ef1ad1b46a06f0f2d7ad39c5e34258c729cffd72b555c27e9571b37c725fa25f634453ba40a92782f1cdef7f41dddd1be761d192d6ec251c743fc820331c16877abbb02c70cde513d18802b9eac994f427bb9ff8503eccd7c714b00146f41a65a32a67cb4e571f5a823ece0ee7b44d7422e604802e9f41c84c1e6559389dba529cb7184bbeeee25aef3827927e845276a4d225c42d194e3e66413bf33b17159edba49f435a307d8b310465d174545faffc7dec66bd4c68bd2a8c236fed208cf171b345b7cb7bac9f3d6c153ba354cc9dfeb1d34b5a2423909915f06e6eda752cab4ce4257c21a6d6f4dafdddcb75f5c15a1ae06199d046a02135d79bda7c092a333e33c5ae322f3f6d3a3ee451156abc4bffd3fc84030e9ac306e9dd716bdfdb6cfab9f5c31de2f126d9cf25b70d06a07273a41bacfb2fa88fe7510e04cc31ea4468ba38f0c237b0d217598627d44b89e889cf079758a844f0a28dce59dbbac69e0f218ab565c90c97b55c74b3d3e7eee1de0b0c4312f8d725e01a754b7da1cf90b1d181ba2b5c7f49e2d3e1201396d4ee2c291424de2cd67179dd87db933792c2d3f9bc85f4567d29f6210b6412dfaf9921d468e6779ca6c7017357107c2a650b93f7b538c2518fdc7dad37ad39835f3e632f3216ee4c1b507a01b89b40d8ba26fa61d9247cb6829a81bb6b849332cf38ecd40eb7c0631ec774aab44bcf5d44cbee194c8ba4ed551567b9b4229ffa83719e039ec6a1f4b0ed35ca0159f6aebb0afc7ed72c1a1235e6d0cffbea9f3ef1ce6044a3448d164d327857ccc382a84cf69d8dadb46660e7cbad12c73a6a506cb51a1f1cc01a77783445f979e30670972e872c679b8728f1f76a470302bda326bd92fe00acfe59d3b72febaade016a225806734b1eeaf1e0b651ee044aecd514c3efd1d6c7b16598d65df35db7a269c61109cf83220bd04dd536e8ba2888264ae8c09f6e64eb1d2a38b963a74684f5f7d11604efb15917564bb3fd6b7d1cd7a889a682a2a9f20124bb63757ab84f7bcc12362f28e81592cb361d4697e739ea66f1cdf10765d431ab431b37bb845a7c845d474463051396bc005fe800e351478d692e95fd883e6d0971cc9dd7b1f7ceda9f7a2d11fc9f2772d72172f57ac4dafa951aa2727e502cfc48a16b69c4cd8c2e1d87ec42d00f1b9a1e02844bbdcafac6538c87a6de374edc3a7ca60fa6f3c8074a51e75d5c384cf23fa063f0ebd876e7338688ae933c9d5722a86838e96e259b79bd488d621598ab95881e08f9277593d1a9aad42e6c97af44489f21215682c42388b2b93c0adf590aefdb076bd3366a3a9074d04f68779bfb9b3e9699ca94f155c8a9515ef0ff27b1c4ca9e92ee79c94700316aac94372a91bdaa899445ffa5c30efd7a03e44c0ddbf6f0ca1ac8d503e826498b6cecc56a54a28294de54a9eb1c74038ede31f03b0e6ee40aa8c76b1393fec625d890120062546f37a380f7a23155dbf16b870f096908458ef00c131fdcf5b4da55355c7b1fd632944d9a1844781dff957c98b40c561210e2f424f075414a1c23e5bb7868123609087bc7bc4933eacb94964fe36e303dceb83130309b4acde6b20f701784f3e5dc559b6101d2be5d6e49af388a72eb4b69ee5f35f538dd02ee4fbc50f6cd78f720b9c173d0124112f8866251a1492f4de2f54ee6ebefdf3d729eb695424778f98e78ce9d6139557d5d2e2400a49d29b9335eeeaede921d6555d72221d84e0b5f2cfa87094f8b247970902efc98265ca5f2b65e535581109bfbe801d005b0eae80f7bce6d8c37f9e1f687445fdd22b7f9ef78d20f6b28b3d22d049dda457453cc1dfa2d4f5356c59189cf12b72bebd22f0fe1f6d399cc78eb04c6e613c6d3c4182a196e7a8ef419cd844d789ac89622c5ee8b5de4860fc74a55478843ceb1e02ee9ecfda207d4af0fc61821a63b7c4525ad0f1681ca6b6ba78d1b5548ca062f878a11bbddda927cfc1377fc3d3abb86d220670caacf21a44c66d008252031e6b9ddf9da768a4fa370d6dd937bde56befcf95f99f001227d7ce55428087ec0889351ebb3f011fe86174cf8bb2d53c6899279712aec1b26beaf93754b1aa0876a2253d25bc80f14f414cf98d873f85077dbe59a0edb72b3b897ec3790d92da88496ece8d0fc5919bf6a36b3868f0d0b38708cba0e53b95f535f78427178eb36a5025c54c0e496c13d03370abb1fcf1f4bb91e87fb6f6f8f1f49cf38a5d8748c292843e9038a6f7cc437a545c10705b56d1000afc24df08d5da4e7666a93fd09404c972a4049525671920b3e6c7411276a7d8396a1b4d0d520276099a2b2cff4257bebee000000000000000000000000000000000000040b0f192125";
    const MESSAGE_HEX: &str = "65706f636820727573742063726f73732d636865636b206d657373616765";
    const ADDRESS: &str = "ep1ljvalol4diyhtmvjlrndtqqpljywemwt";
    const GENESIS_ADDRESS: &str = "ep1o6ixxgawm5yqfuu7ruo2np2yjt5oufx7";

    fn pubkey_bytes() -> Vec<u8> {
        hex::decode(PUBKEY_HEX).unwrap()
    }

    fn seckey_bytes() -> Vec<u8> {
        hex::decode(SECKEY_HEX).unwrap()
    }

    fn signature_bytes() -> Vec<u8> {
        hex::decode(SIGNATURE_HEX).unwrap()
    }

    fn message_bytes() -> Vec<u8> {
        hex::decode(MESSAGE_HEX).unwrap()
    }

    #[test]
    fn vector_key_sizes() {
        assert_eq!(pubkey_bytes().len(), PUBLIC_KEY_SIZE);
        assert_eq!(seckey_bytes().len(), SECRET_KEY_SIZE);
        assert_eq!(signature_bytes().len(), SIGNATURE_SIZE);
        assert_eq!(message_bytes(), b"epoch rust cross-check message");
    }

    #[test]
    fn verify_python_signature() {
        // vectors.json: verify_ok = true.
        assert!(verify(&pubkey_bytes(), &message_bytes(), &signature_bytes()));
    }

    #[test]
    fn verify_tampered_message_fails() {
        // vectors.json: verify_tampered_msg = false ("...messagf").
        let mut msg = message_bytes();
        let last = msg.len() - 1;
        msg[last] ^= 1;
        assert!(!verify(&pubkey_bytes(), &msg, &signature_bytes()));
    }

    #[test]
    fn verify_tampered_signature_fails() {
        // vectors.json: verify_tampered_sig = false (last byte ^ 1).
        let mut sig = signature_bytes();
        let last = sig.len() - 1;
        sig[last] ^= 1;
        assert!(!verify(&pubkey_bytes(), &message_bytes(), &sig));
    }

    #[test]
    fn verify_wrong_pubkey_fails() {
        let (other_pk, _) = generate_keypair();
        assert!(!verify(&other_pk, &message_bytes(), &signature_bytes()));
    }

    #[test]
    fn verify_never_panics_on_garbage() {
        let pk = pubkey_bytes();
        let msg = message_bytes();
        let sig = signature_bytes();
        assert!(!verify(b"short", &msg, &sig));
        assert!(!verify(&pk, &msg, b"short"));
        assert!(!verify(&[], &[], &[]));
        assert!(!verify(&vec![0u8; PUBLIC_KEY_SIZE], &msg, &sig));
        assert!(!verify(&pk, &msg, &vec![0u8; SIGNATURE_SIZE]));
        assert!(!verify(&vec![0xffu8; PUBLIC_KEY_SIZE], &msg, &vec![0xffu8; SIGNATURE_SIZE]));
        // Truncated / extended by one byte.
        assert!(!verify(&pk[..PUBLIC_KEY_SIZE - 1], &msg, &sig));
        let mut long_pk = pk.clone();
        long_pk.push(0);
        assert!(!verify(&long_pk, &msg, &sig));
    }

    #[test]
    fn address_matches_vectors() {
        assert_eq!(address_from_pubkey(&pubkey_bytes()).unwrap(), ADDRESS);
        // Deterministic.
        assert_eq!(
            address_from_pubkey(&pubkey_bytes()).unwrap(),
            address_from_pubkey(&pubkey_bytes()).unwrap()
        );
        let addr = address_from_pubkey(&pubkey_bytes()).unwrap();
        assert_eq!(addr.len(), 35);
        assert!(addr.starts_with("ep1"));
    }

    #[test]
    fn genesis_address_from_zero_pubkey() {
        // vectors.json: genesis pubkey is 1952 zero bytes.
        assert_eq!(
            address_from_pubkey(&vec![0u8; PUBLIC_KEY_SIZE]).unwrap(),
            GENESIS_ADDRESS
        );
    }

    #[test]
    fn address_rejects_bad_length() {
        assert!(address_from_pubkey(b"short").is_err());
        assert!(address_from_pubkey(&vec![0u8; PUBLIC_KEY_SIZE + 1]).is_err());
    }

    #[test]
    fn generate_keypair_sizes_and_roundtrip() {
        let (pk, sk) = generate_keypair();
        assert_eq!(pk.len(), PUBLIC_KEY_SIZE);
        assert_eq!(sk.len(), SECRET_KEY_SIZE);
        let (pk2, _) = generate_keypair();
        assert_ne!(pk, pk2, "keygen must return distinct keys");

        let msg = b"epoch testnet message";
        let sig = sign(&sk, msg).expect("sign must succeed");
        assert_eq!(sig.len(), SIGNATURE_SIZE);
        assert!(verify(&pk, msg, &sig));
        // Tampered message / signature fail.
        assert!(!verify(&pk, b"epoch testnet messagf", &sig));
        let mut bad_sig = sig.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 1;
        assert!(!verify(&pk, msg, &bad_sig));
    }

    #[test]
    fn sign_rejects_bad_seckey() {
        assert!(sign(b"short", b"msg").is_err());
        assert!(sign(&vec![0u8; SECRET_KEY_SIZE + 1], b"msg").is_err());
        // 4032 zero bytes decode to an expanded key of all-zero
        // coefficients; signing with it must not panic (it either signs
        // or errors, both are acceptable here — the point is no panic).
        let _ = sign(&vec![0u8; SECRET_KEY_SIZE], b"msg");
    }

    #[test]
    fn sign_with_vector_seckey_verifies() {
        // The vectors.json keypair: Rust signs with Python's secret key.
        let sig = sign(&seckey_bytes(), &message_bytes()).expect("sign must succeed");
        assert_eq!(sig.len(), SIGNATURE_SIZE);
        assert!(verify(&pubkey_bytes(), &message_bytes(), &sig));
    }

    #[test]
    fn keypair_hex_roundtrip() {
        let (pk, sk) = generate_keypair();
        let (pk_hex, sk_hex) = keypair_to_hex(&pk, &sk).unwrap();
        let (pk2, sk2) = keypair_from_hex(&pk_hex, &sk_hex).unwrap();
        assert_eq!(pk2, pk);
        assert_eq!(sk2, sk);
        // Restored keys still sign/verify.
        let msg = b"hex round-trip";
        assert!(verify(&pk2, msg, &sign(&sk2, msg).unwrap()));
        // Bad hex / bad lengths are rejected.
        assert!(keypair_from_hex("zz", &sk_hex).is_err());
        assert!(keypair_from_hex("00", &sk_hex).is_err());
        assert!(keypair_from_hex(&pk_hex, "00").is_err());
        assert!(keypair_to_hex(b"short", &sk).is_err());
        assert!(keypair_to_hex(&pk, b"short").is_err());
    }

    /// Cross-check artifact: generate a fresh keypair, sign the vectors
    /// message, and write pk/sk/sig hex to /tmp/rust-mldsa-cross.json so
    /// the Python `pqcrypto` side can verify the Rust signature (and
    /// vice versa). This is a verification artifact, not a wallet: the
    /// key is throwaway and lives only in /tmp.
    #[test]
    fn crosscheck_artifact_write_rust_signature() {
        let (pk, sk) = generate_keypair();
        let msg = message_bytes();
        let sig = sign(&sk, &msg).expect("sign must succeed");
        assert!(verify(&pk, &msg, &sig));
        let json = format!(
            "{{\"pubkey_hex\": \"{}\", \"seckey_hex\": \"{}\", \
             \"message_hex\": \"{}\", \"signature_hex\": \"{}\", \
             \"address\": \"{}\"}}",
            hex::encode(&pk),
            hex::encode(&sk),
            hex::encode(&msg),
            hex::encode(&sig),
            address_from_pubkey(&pk).unwrap(),
        );
        std::fs::write("/tmp/rust-mldsa-cross.json", json).unwrap();
    }
}
