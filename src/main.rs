#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::time::Instant;
use tracing::info;

// Re-use utilities from the shared oauth-verify crate
use oauth_verify::base64url::base64url_encode_no_pad;

fn internal_hash_host(data: &[u8]) -> [u8; 32] {
    use blake2::Blake2b512;
    use sha2::Digest;
    let full = Blake2b512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

fn internal_hash_multi_host(slices: &[&[u8]]) -> [u8; 32] {
    let mut preimage = Vec::new();
    for s in slices {
        preimage.extend_from_slice(&(s.len() as u32).to_le_bytes());
        preimage.extend_from_slice(s);
    }
    internal_hash_host(&preimage)
}

/// Pad big-endian bytes to exactly `target_len`, left-padding with zeros.
fn pad_be(bytes: &[u8], target_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; target_len];
    let offset = target_len.saturating_sub(bytes.len());
    let copy_len = bytes.len().min(target_len);
    out[offset..offset + copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    out
}

pub fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    info!("=== zkLogin-Jolt: OAuth identity proof ===");

    // ── 1. Generate test RSA-2048 key pair ────────────────────────────
    info!("Generating RSA-2048 test key...");
    use rand::rngs::OsRng;
    use rsa::{
        pkcs1v15::SigningKey,
        signature::Signer,
        traits::PublicKeyParts,
        RsaPrivateKey,
    };

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).expect("keygen failed");
    let modulus_bytes = pad_be(&private_key.n().to_bytes_be(), 256);
    info!("RSA modulus: {} bytes", modulus_bytes.len());

    // ── 2. Build test JWT claims ──────────────────────────────────────
    // Use the same claim values as the kzero-circuit Google test JWT
    // (same iss, same-length sub/aud, same provider) for parity with the
    // Circom/Groth16 benchmark. Only difference: nonce uses Blake2b, not Poseidon.
    let eph_public_key = [0xABu8; 32]; // ephemeral key (32 bytes, same size as Ed25519)
    let max_epoch: u64 = 190; // same as the Circom test
    let jwt_randomness = [0x42u8; 16];
    let salt = b"my-secret-salt-value-1234567890!"; // 32 bytes
    let kc_name = b"sub";
    let kc_value = b"111140461530246164526"; // same sub as the Google test JWT
    let aud_value = b"560629365517-mt9j9arflcgi35i8hpoptr66qgo1lmfm.apps.googleusercontent.com";
    let iss_value = b"https://accounts.google.com";

    // Derive nonce: Blake2b(eph_pk ‖ max_epoch ‖ randomness)
    let mut nonce_pre = Vec::new();
    nonce_pre.extend_from_slice(&eph_public_key);
    nonce_pre.extend_from_slice(&max_epoch.to_le_bytes());
    nonce_pre.extend_from_slice(&jwt_randomness);
    let nonce_hash = internal_hash_host(&nonce_pre);
    let nonce_b64 = base64url_encode_no_pad(&nonce_hash);
    let nonce_str = String::from_utf8(nonce_b64.clone()).unwrap();
    info!("Derived nonce: {}", nonce_str);

    // Build JSON payload
    let payload_json = format!(
        r#"{{"iss":"{}","sub":"{}","aud":"{}","nonce":"{}","email_verified":true,"iat":1700000000,"exp":1700003600}}"#,
        std::str::from_utf8(iss_value).unwrap(),
        std::str::from_utf8(kc_value).unwrap(),
        std::str::from_utf8(aud_value).unwrap(),
        nonce_str,
    );
    info!("Payload: {}", payload_json);

    // Build JWT header
    let header_json = r#"{"alg":"RS256","typ":"JWT","kid":"test-key-1"}"#;

    // Base64url encode
    let header_b64 = base64url_encode_no_pad(header_json.as_bytes());
    let payload_b64 = base64url_encode_no_pad(payload_json.as_bytes());

    // Unsigned JWT = header_b64 + "." + payload_b64
    let mut unsigned_jwt = Vec::new();
    unsigned_jwt.extend_from_slice(&header_b64);
    unsigned_jwt.push(b'.');
    unsigned_jwt.extend_from_slice(&payload_b64);
    info!(
        "Unsigned JWT: {} bytes",
        unsigned_jwt.len()
    );

    // ── 3. Sign with RSA-SHA256 ───────────────────────────────────────
    let signing_key = SigningKey::<sha2::Sha256>::new(private_key);
    let signature = signing_key.sign(&unsigned_jwt);
    let sig_bytes: Vec<u8> = Box::<[u8]>::from(signature).into_vec();
    let sig_padded = pad_be(&sig_bytes, 256);
    info!("RSA signature: {} bytes", sig_padded.len());

    // ── 4. Sanity check: verify signature on host ─────────────────────
    {
        use sha2::Digest;
        let jwt_hash: [u8; 32] = sha2::Sha256::digest(&unsigned_jwt).into();
        info!("jwt_hash: {:02x?}", &jwt_hash[..8]);
        info!("sig[0..8]: {:02x?}", &sig_padded[..8]);
        info!("mod[0..8]: {:02x?}", &modulus_bytes[..8]);
        info!("sig len: {}, mod len: {}", sig_padded.len(), modulus_bytes.len());

        // Cross-check with rsa crate's own verification
        use rsa::{pkcs1v15::VerifyingKey, signature::Verifier, RsaPublicKey};
        let pub_key = RsaPublicKey::new(
            rsa::BigUint::from_bytes_be(&modulus_bytes),
            rsa::BigUint::from(65537u32),
        ).unwrap();
        let verifying_key = VerifyingKey::<sha2::Sha256>::new(pub_key);
        let sig_obj = rsa::pkcs1v15::Signature::try_from(sig_padded.as_slice()).unwrap();
        verifying_key.verify(&unsigned_jwt, &sig_obj).expect("rsa crate verify failed");
        info!("rsa crate verification: OK");

        // Note: can't test advice-based RSA on host (advice tape is RISC-V only).
        // The rsa crate verification above confirms the signature is valid.
    }

    // ── 5. Compute expected outputs (for verification) ────────────────
    let hashed_salt = internal_hash_host(salt);
    let address_seed = internal_hash_multi_host(&[
        kc_name.as_slice(),
        kc_value.as_slice(),
        aud_value.as_slice(),
        &hashed_salt,
    ]);
    info!("Expected address_seed: {:02x?}", &address_seed[..8]);

    // ── 6. Compile, preprocess, prove ─────────────────────────────────
    info!("Compiling guest program...");
    let target_dir = "/tmp/jolt-zklogin-targets";
    let mut program = guest::compile_zklogin_verify(target_dir);

    info!("Preprocessing...");
    let shared =
        guest::preprocess_shared_zklogin_verify(&mut program).expect("shared preprocess failed");
    let prover_prep = guest::preprocess_prover_zklogin_verify(shared.clone());
    let verifier_setup = prover_prep.generators.to_verifier_setup();
    let blindfold_setup = prover_prep.blindfold_setup();
    let verifier_prep =
        guest::preprocess_verifier_zklogin_verify(shared, verifier_setup, Some(blindfold_setup));

    let prove = guest::build_prover_zklogin_verify(program, prover_prep);
    let verify = guest::build_verifier_zklogin_verify(verifier_prep);

    info!("Generating proof...");
    let t = Instant::now();
    let (output, proof, io) = prove(
        unsigned_jwt.clone(),
        sig_padded.clone(),
        modulus_bytes.clone(),
        eph_public_key.to_vec(),
        max_epoch,
        jwt_randomness.to_vec(),
        salt.to_vec(),
        kc_name.to_vec(),
        kc_value.to_vec(),
        aud_value.to_vec(),
        iss_value.to_vec(),
    );
    let prove_time = t.elapsed();
    info!("Prover time: {:.2}s", prove_time.as_secs_f64());

    // ── 7. Measure and write proof ────────────────────────────────────
    {
        use jolt_sdk::Serializable;
        let proof_size = proof.size().expect("proof size");
        info!("Proof size: {} bytes ({:.1} KB)", proof_size, proof_size as f64 / 1024.0);
        proof.save_to_file("proof.bin").expect("write proof.bin");
        info!("Written proof.bin");
    }

    // ── 8. Decode and display outputs ─────────────────────────────────
    assert!(output.len() == 128, "expected 128-byte output");
    let out_all_hash = &output[0..32];
    let out_addr_seed = &output[32..64];
    let out_header_hash = &output[64..96];
    let out_modulus_hash = &output[96..128];

    info!("--- Proof Output ---");
    info!("all_inputs_hash: {:02x?}", &out_all_hash[..8]);
    info!("address_seed:    {:02x?}", &out_addr_seed[..8]);
    info!("header_hash:     {:02x?}", &out_header_hash[..8]);
    info!("modulus_hash:    {:02x?}", &out_modulus_hash[..8]);

    assert!(
        out_addr_seed == address_seed,
        "address seed mismatch between host and guest"
    );

    // ── 8. Verify proof ───────────────────────────────────────────────
    info!("Verifying proof...");
    let t = Instant::now();
    let valid = verify(
        unsigned_jwt,
        sig_padded,
        modulus_bytes,
        eph_public_key.to_vec(),
        max_epoch,
        jwt_randomness.to_vec(),
        salt.to_vec(),
        kc_name.to_vec(),
        kc_value.to_vec(),
        aud_value.to_vec(),
        iss_value.to_vec(),
        output,
        io.panic,
        proof,
    );
    let verify_time = t.elapsed();
    info!("Verifier time: {:.2}s", verify_time.as_secs_f64());
    info!("Proof valid: {valid}");

    assert!(valid, "proof verification failed!");
    info!("zkLogin proof verified successfully.");
}
