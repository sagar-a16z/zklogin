// ======================================================================
// zkLogin-Jolt: OAuth identity proof via Jolt zkVM
//
// Protocol (modified from Sui's Circom/Groth16 zkLogin):
//   Given a JWT from an OAuth provider (Google, Apple, etc.), prove:
//   1. JWT has valid RSA-SHA256 signature from the provider
//   2. JWT nonce binds to an ephemeral keypair + epoch
//   3. JWT contains the claimed identity (sub/email)
//   4. Address seed is correctly derived from the identity
//
// Hash choices vs original:
//   - SHA-256: JWT signature verification (must match OAuth provider)
//   - Blake2b-256: all internal commitments (replaces Poseidon-over-BN254)
//
// With Jolt inlines, Blake2b is ~5x faster than SHA-256.
// The original used Poseidon because it's cheap in R1CS circuits;
// in a zkVM, Blake2b is cheaper than Poseidon (which needs BN254
// field arithmetic that has no Jolt inline).
// ======================================================================

// ----- Base64URL codec ------------------------------------------------

pub fn base64url_decode(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &ch in input {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => panic!("invalid base64url char"),
        };
        buf = (buf << 6) | val as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    output
}

pub fn base64url_encode_no_pad(input: &[u8]) -> Vec<u8> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 < input.len() {
        let (b0, b1, b2) = (input[i] as u32, input[i + 1] as u32, input[i + 2] as u32);
        out.push(T[(b0 >> 2) as usize]);
        out.push(T[((b0 & 3) << 4 | b1 >> 4) as usize]);
        out.push(T[((b1 & 0xf) << 2 | b2 >> 6) as usize]);
        out.push(T[(b2 & 0x3f) as usize]);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let b0 = input[i] as u32;
            out.push(T[(b0 >> 2) as usize]);
            out.push(T[((b0 & 3) << 4) as usize]);
        }
        2 => {
            let (b0, b1) = (input[i] as u32, input[i + 1] as u32);
            out.push(T[(b0 >> 2) as usize]);
            out.push(T[((b0 & 3) << 4 | b1 >> 4) as usize]);
            out.push(T[((b1 & 0xf) << 2) as usize]);
        }
        _ => {}
    }
    out
}

// ----- JSON claim extraction ------------------------------------------

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}

/// Extract a JSON value for a given key from a flat JSON object.
/// Only matches keys at the top level (preceded by `{` or `,` + optional whitespace).
/// Returns the raw value bytes (strings without quotes).
pub fn json_get_value<'a>(json: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pattern = Vec::with_capacity(key.len() + 2);
    pattern.push(b'"');
    pattern.extend_from_slice(key);
    pattern.push(b'"');

    // Search for the pattern, ensuring it's a top-level key (preceded by { or ,)
    let mut search_from = 0;
    let key_pos = loop {
        let pos = find_bytes(&json[search_from..], &pattern)?;
        let abs_pos = search_from + pos;
        // Check that this is a key position: preceded by { or , (with optional whitespace)
        let mut j = abs_pos;
        while j > 0 && matches!(json[j - 1], b' ' | b'\t' | b'\n' | b'\r') {
            j -= 1;
        }
        if j == 0 || json[j - 1] == b'{' || json[j - 1] == b',' {
            break abs_pos;
        }
        // Not a key — skip past this match and keep searching
        search_from = abs_pos + 1;
    };
    let mut i = key_pos + pattern.len();

    // skip whitespace
    while i < json.len() && matches!(json[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= json.len() || json[i] != b':' {
        return None;
    }
    i += 1;
    while i < json.len() && matches!(json[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= json.len() {
        return None;
    }

    if json[i] == b'"' {
        i += 1;
        let start = i;
        while i < json.len() && json[i] != b'"' {
            if json[i] == b'\\' {
                i += 1;
            }
            i += 1;
        }
        Some(&json[start..i])
    } else {
        let start = i;
        while i < json.len() && !matches!(json[i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r') {
            i += 1;
        }
        Some(&json[start..i])
    }
}

// ----- Internal hashing (Blake2b-256, replaces Poseidon) --------------

/// Blake2b-256 for all internal protocol commitments.
///
/// To use the Jolt Blake2b inline for ~5x speedup, replace body with:
///   jolt_inlines_blake2::Blake2b256::digest(data)
fn internal_hash(data: &[u8]) -> [u8; 32] {
    use blake2::Blake2b512;
    use sha2::Digest;
    let full = Blake2b512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// Hash multiple length-prefixed slices (domain separation prevents collisions).
fn internal_hash_multi(slices: &[&[u8]]) -> [u8; 32] {
    let mut preimage = Vec::new();
    for s in slices {
        preimage.extend_from_slice(&(s.len() as u32).to_le_bytes());
        preimage.extend_from_slice(s);
    }
    internal_hash(&preimage)
}

// ----- RSA-2048 advice-based modexp -----------------------------------
//
// The host computes (quotient, remainder) for each modular multiply step.
// The guest only verifies: a*b == q*n + r AND r < n.
// 17 steps for e=65537: ~461K cycles (vs ~12M for in-guest Montgomery).

pub mod bignum;

use ruint::Uint;
type Uint2048 = Uint<2048, 32>;
// Uint4096 is used inside the #[jolt::advice] function (compiled only during compute_advice)
#[allow(dead_code)]
type Uint4096 = Uint<4096, 64>;

/// Advice function: host computes (q, r) for a*b mod n.
/// Runs natively on host during compute_advice pass;
/// during proving, result is read from the advice tape.
#[jolt::advice]
fn modmul_2048_step(
    a: [u64; 32],
    b: [u64; 32],
    n: [u64; 32],
) -> jolt::UntrustedAdvice<([u64; 32], [u64; 32])> {
    let a_wide = Uint4096::from_limbs({
        let mut l = [0u64; 64];
        l[..32].copy_from_slice(&a);
        l
    });
    let b_wide = Uint4096::from_limbs({
        let mut l = [0u64; 64];
        l[..32].copy_from_slice(&b);
        l
    });
    let n_wide = Uint4096::from_limbs({
        let mut l = [0u64; 64];
        l[..32].copy_from_slice(&n);
        l
    });

    let product = a_wide * b_wide;
    let q = product / n_wide;
    let r = product % n_wide;

    let mut q_limbs = [0u64; 32];
    q_limbs.copy_from_slice(&q.as_limbs()[..32]);
    let mut r_limbs = [0u64; 32];
    r_limbs.copy_from_slice(&r.as_limbs()[..32]);

    (q_limbs, r_limbs)
}

/// Advice-based sig^65537 mod n: 16 squarings + 1 multiply.
fn rsa_modexp_2048_advice(sig_limbs: &[u64; 32], n_limbs: &[u64; 32]) -> [u64; 32] {
    let mut current = *sig_limbs;

    for _ in 0..16 {
        let (q, r) = *modmul_2048_step(current, current, *n_limbs);
        jolt::check_advice!(bignum::verify_modsquare(&current, &q, n_limbs, &r));
        jolt::check_advice!(bignum::lt(&r, n_limbs));
        current = r;
    }

    let (q, r) = *modmul_2048_step(current, *sig_limbs, *n_limbs);
    jolt::check_advice!(bignum::verify_modmul(&current, sig_limbs, &q, n_limbs, &r));
    jolt::check_advice!(bignum::lt(&r, n_limbs));

    r
}

/// Verify RSA PKCS#1 v1.5 signature with SHA-256 and e=65537.
pub fn rsa_verify_pkcs1_sha256(signature: &[u8], modulus: &[u8], message_hash: &[u8; 32]) {
    assert!(signature.len() == 256, "signature must be 256 bytes");
    assert!(modulus.len() == 256, "modulus must be 256 bytes");

    // Convert BE bytes to little-endian u64 limbs for bignum ops
    let sig_uint = Uint2048::from_be_slice(signature);
    let n_uint = Uint2048::from_be_slice(modulus);
    let sig_limbs = *sig_uint.as_limbs();
    let n_limbs = *n_uint.as_limbs();

    let em_limbs = rsa_modexp_2048_advice(&sig_limbs, &n_limbs);
    let em_uint = Uint2048::from_limbs(em_limbs);
    let em = em_uint.to_be_bytes_vec();

    // PKCS#1 v1.5 format for SHA-256 (2048-bit / 256-byte key):
    //   0x00 0x01 [0xFF * 202] 0x00 [19-byte DER prefix] [32-byte hash]
    assert!(em[0] == 0x00, "PKCS1: byte 0");
    assert!(em[1] == 0x01, "PKCS1: byte 1");
    for i in 2..204 {
        assert!(em[i] == 0xFF, "PKCS1: padding byte");
    }
    assert!(em[204] == 0x00, "PKCS1: separator");

    const DER: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x01, 0x05, 0x00, 0x04, 0x20,
    ];
    for i in 0..19 {
        assert!(em[205 + i] == DER[i], "PKCS1: DER prefix");
    }
    for i in 0..32 {
        assert!(em[224 + i] == message_hash[i], "PKCS1: hash mismatch");
    }
}

// ----- Main provable function -----------------------------------------

/// zkLogin verification as a Jolt guest program.
///
/// Proves that the caller possesses a valid OAuth JWT that:
///   - is correctly signed by the provider (RSA-SHA256)
///   - contains a nonce binding to eph_public_key + max_epoch
///   - contains the identity claim matching the address seed
///
/// Returns 128 bytes:
///   [0..32]   all_inputs_hash  (single commitment for on-chain check)
///   [32..64]  address_seed     (used to derive the Sui address)
///   [64..96]  header_hash      (commitment to JWT header / key ID)
///   [96..128] modulus_hash     (commitment to provider's RSA pubkey)
#[jolt::provable(
    max_trace_length = 1048576,
    stack_size = 1048576,
    heap_size = 33554432,
    max_input_size = 65536,
    max_output_size = 4096
)]
fn zklogin_verify(
    // base64url(header) + "." + base64url(payload)
    unsigned_jwt: Vec<u8>,
    // RSA-2048 signature, 256 bytes big-endian
    jwt_signature: Vec<u8>,
    // RSA-2048 modulus from provider's JWK, 256 bytes big-endian
    rsa_modulus: Vec<u8>,
    // Ephemeral public key, 32 bytes
    eph_public_key: Vec<u8>,
    // Maximum epoch for ephemeral key validity
    max_epoch: u64,
    // 16-byte randomness for nonce derivation
    jwt_randomness: Vec<u8>,
    // User's secret salt
    salt: Vec<u8>,
    // Key claim name, e.g. b"sub" or b"email"
    kc_name: Vec<u8>,
    // Key claim value (the user's identity string)
    kc_value: Vec<u8>,
    // OAuth audience / client ID
    aud_value: Vec<u8>,
    // Issuer, e.g. b"https://accounts.google.com"
    iss_value: Vec<u8>,
) -> Vec<u8> {
    use jolt::{start_cycle_tracking, end_cycle_tracking};

    // ── 1. SHA-256 of the unsigned JWT ────────────────────────────────
    start_cycle_tracking("sha256_jwt");
    use sha2::{Digest, Sha256};
    let jwt_hash: [u8; 32] = Sha256::digest(&unsigned_jwt).into();
    end_cycle_tracking("sha256_jwt");

    // ── 2. RSA-2048 signature verification ────────────────────────────
    start_cycle_tracking("rsa_verify");
    rsa_verify_pkcs1_sha256(&jwt_signature, &rsa_modulus, &jwt_hash);
    end_cycle_tracking("rsa_verify");

    // ── 3. Parse JWT and verify claims ────────────────────────────────
    start_cycle_tracking("jwt_parse_claims");
    let dot_pos = unsigned_jwt
        .iter()
        .position(|&b| b == b'.')
        .expect("JWT missing dot");
    let header_b64 = &unsigned_jwt[..dot_pos];
    let payload_b64 = &unsigned_jwt[dot_pos + 1..];
    let payload = base64url_decode(payload_b64);

    // Key claim (sub / email)
    let actual_kc = json_get_value(&payload, &kc_name).expect("key claim not found in JWT");
    assert!(
        actual_kc == kc_value.as_slice(),
        "key claim value mismatch"
    );

    // Audience
    let actual_aud = json_get_value(&payload, b"aud").expect("aud not found in JWT");
    assert!(
        actual_aud == aud_value.as_slice(),
        "aud mismatch"
    );

    // Issuer
    let actual_iss = json_get_value(&payload, b"iss").expect("iss not found in JWT");
    assert!(
        actual_iss == iss_value.as_slice(),
        "iss mismatch"
    );
    end_cycle_tracking("jwt_parse_claims");

    // ── 4. Nonce verification ─────────────────────────────────────────
    start_cycle_tracking("nonce_verify");
    let mut nonce_pre = Vec::with_capacity(56);
    nonce_pre.extend_from_slice(&eph_public_key);
    nonce_pre.extend_from_slice(&max_epoch.to_le_bytes());
    nonce_pre.extend_from_slice(&jwt_randomness);
    let nonce_hash = internal_hash(&nonce_pre);
    let expected_nonce = base64url_encode_no_pad(&nonce_hash);

    let actual_nonce = json_get_value(&payload, b"nonce").expect("nonce not found in JWT");
    assert!(
        actual_nonce == expected_nonce.as_slice(),
        "nonce mismatch"
    );
    end_cycle_tracking("nonce_verify");

    // ── 5. email_verified check (only when key claim is email) ────────
    if kc_name == b"email" {
        let ev = json_get_value(&payload, b"email_verified");
        assert!(
            ev == Some(b"true" as &[u8]),
            "email_verified must be true"
        );
    }

    // ── 6. Compute address seed ───────────────────────────────────────
    start_cycle_tracking("address_seed");
    let hashed_salt = internal_hash(&salt);
    let address_seed = internal_hash_multi(&[&kc_name, &kc_value, &aud_value, &hashed_salt]);
    end_cycle_tracking("address_seed");

    // ── 7. Public output commitments ──────────────────────────────────
    start_cycle_tracking("output_commitments");
    let header_hash = internal_hash(header_b64);
    let modulus_hash = internal_hash(&rsa_modulus);

    let all_inputs_hash = internal_hash_multi(&[
        &eph_public_key,
        &max_epoch.to_le_bytes(),
        &address_seed,
        &iss_value,
        &header_hash,
        &modulus_hash,
    ]);
    end_cycle_tracking("output_commitments");

    // ── 8. Return public outputs ──────────────────────────────────────
    let mut output = Vec::with_capacity(128);
    output.extend_from_slice(&all_inputs_hash); // 32 B
    output.extend_from_slice(&address_seed); //    32 B
    output.extend_from_slice(&header_hash); //     32 B
    output.extend_from_slice(&modulus_hash); //    32 B
    output
}
