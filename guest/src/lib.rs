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

use oauth_verify::{base64url, json, hash, bignum, pkcs1};

// ----- RSA-2048 advice-based modexp -----------------------------------

use ruint::Uint;
type Uint2048 = Uint<2048, 32>;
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

    let sig_uint = Uint2048::from_be_slice(signature);
    let n_uint = Uint2048::from_be_slice(modulus);
    let sig_limbs = *sig_uint.as_limbs();
    let n_limbs = *n_uint.as_limbs();

    let em_limbs = rsa_modexp_2048_advice(&sig_limbs, &n_limbs);
    let em_uint = Uint2048::from_limbs(em_limbs);
    let em = em_uint.to_be_bytes_vec();

    pkcs1::verify_pkcs1_sha256_padding(&em, message_hash);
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
    let payload = base64url::base64url_decode(payload_b64);

    // Key claim (sub / email)
    let actual_kc = json::json_get_value(&payload, &kc_name).expect("key claim not found in JWT");
    assert!(
        actual_kc == kc_value.as_slice(),
        "key claim value mismatch"
    );

    // Audience
    let actual_aud = json::json_get_value(&payload, b"aud").expect("aud not found in JWT");
    assert!(
        actual_aud == aud_value.as_slice(),
        "aud mismatch"
    );

    // Issuer
    let actual_iss = json::json_get_value(&payload, b"iss").expect("iss not found in JWT");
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
    let nonce_hash = hash::internal_hash(&nonce_pre);
    let expected_nonce = base64url::base64url_encode_no_pad(&nonce_hash);

    let actual_nonce = json::json_get_value(&payload, b"nonce").expect("nonce not found in JWT");
    assert!(
        actual_nonce == expected_nonce.as_slice(),
        "nonce mismatch"
    );
    end_cycle_tracking("nonce_verify");

    // ── 5. email_verified check (only when key claim is email) ────────
    if kc_name == b"email" {
        let ev = json::json_get_value(&payload, b"email_verified");
        assert!(
            ev == Some(b"true" as &[u8]),
            "email_verified must be true"
        );
    }

    // ── 6. Compute address seed ───────────────────────────────────────
    start_cycle_tracking("address_seed");
    let hashed_salt = hash::internal_hash(&salt);
    let address_seed = hash::internal_hash_multi(&[&kc_name, &kc_value, &aud_value, &hashed_salt]);
    end_cycle_tracking("address_seed");

    // ── 7. Public output commitments ──────────────────────────────────
    start_cycle_tracking("output_commitments");
    let header_hash = hash::internal_hash(header_b64);
    let modulus_hash = hash::internal_hash(&rsa_modulus);

    let all_inputs_hash = hash::internal_hash_multi(&[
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
