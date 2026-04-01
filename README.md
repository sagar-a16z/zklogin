# zkLogin-Jolt

Zero-knowledge OAuth login proof via [Jolt zkVM](https://github.com/a16z/jolt). A reimplementation of [Sui's zkLogin](https://docs.sui.io/concepts/cryptography/zklogin) protocol, replacing Circom/Groth16 with Jolt and swapping Poseidon for Blake2b.

Given a JWT from an OAuth provider (Google, Apple, etc.), proves:
1. The JWT has a valid RSA-SHA256 signature from the provider
2. The JWT nonce binds to an ephemeral keypair + epoch
3. The JWT contains the claimed identity (sub/email)
4. The address seed is correctly derived from the identity

Test data uses the same Google OAuth JWT claims (iss, sub, aud) as the [kzero-circuit](https://github.com/kzero-xyz/kzero-circuit) Circom test suite for parity.

## Performance (Apple M4, single-threaded)

| Metric | Value |
|---|---|
| Total cycles | 706,245 |
| Prover time | 3.9s |
| Verifier time | 0.06s |
| Peak memory (jemalloc) | 1.49 GB |
| Peak memory (system alloc) | 1.80 GB |
| `max_trace_length` | 2^20 (1,048,576) |

### Per-section cycle breakdown

| Section | Cycles | % | What it does |
|---|---|---|---|
| `rsa_verify` | 470,270 | 66.6% | RSA-2048 modexp (advice-verified) + PKCS#1 v1.5 padding check |
| `sha256_jwt` | 43,700 | 6.2% | SHA-256 of unsigned JWT (~407 bytes) |
| `jwt_parse_claims` | 38,703 | 5.5% | Base64 decode + JSON claim extraction (sub, aud, iss) |
| `output_commitments` | 32,923 | 4.7% | Blake2b hashes for header, modulus, all-inputs commitment |
| `address_seed` | 24,918 | 3.5% | Blake2b(salt) + Blake2b(kc_name, kc_value, aud, hashed_salt) |
| `nonce_verify` | 20,402 | 2.9% | Blake2b nonce derivation + base64 encode + JWT match |
| serde + overhead | ~75,329 | 10.7% | Jolt postcard deserialization of function inputs |

### vs Sui zkLogin (Circom/Groth16)

| Metric | Sui zkLogin (Groth16) | zkLogin-Jolt | Notes |
|---|---|---|---|
| **Constraints / cycles** | 1,113,402 R1CS | 706,245 RISC-V | Not directly comparable units |
| **Proving time** | 2.1s (rapidsnark, 16 vCPU GCP) | 3.9s (M4, 1 thread) | Groth16 uses optimized C++/ASM prover |
| **Peak memory** | 1.19 GB (production avg) | 1.49 GB (jemalloc) | Comparable |
| **Verification time** | 2.04ms (BN254 pairing) | 70ms (Dory) | Groth16 verification is a constant-time pairing check |
| **Proof size** | ~256 bytes | larger (Dory PCS) | Groth16 is optimal for proof size |
| **Trusted setup** | Required (111 contributions) | **None** | Jolt is transparent |
| **Guest code** | 2,483 lines Circom + circomlib | 514 lines Rust | Standard language, no DSL |
| **Internal hash** | Poseidon (BN254-native) | Blake2b-256 | Different address scheme |

Sui zkLogin numbers from [Baldimtsi et al., CCS 2024](https://arxiv.org/abs/2401.11735) (Table 2, GCP n2d-standard-16).

## Hash choices vs original zkLogin

| Role | Original (Circom) | This (Jolt) | Why |
|---|---|---|---|
| JWT signature | SHA-256 | SHA-256 | Must match OAuth provider |
| Internal commitments | Poseidon (BN254) | Blake2b-256 | Poseidon needs BN254 field ops (no Jolt inline); Blake2b has inline (~5x faster than SHA-256) |

This changes the address derivation scheme: addresses produced by this protocol are incompatible with Sui's existing zkLogin addresses.

## RSA-2048 approach

Uses Jolt's `#[jolt::advice]` mechanism ([inspired by atheonxyz/jolt#6](https://github.com/atheonxyz/jolt/pull/6)). The host computes `(quotient, remainder)` for each modular multiply; the guest only verifies `a*b == q*n + r` via schoolbook wide multiplication. For e=65537: 16 squarings + 1 multiply = 17 advice-verified steps at ~27K cycles each.

## Running

```bash
RUST_LOG=info cargo run --release
```

## Project structure

```
guest/src/lib.rs      # Jolt guest: provable zklogin_verify function
guest/src/bignum.rs   # Wide multiply + advice verification (2048-bit)
guest/src/main.rs     # RISC-V binary stub
src/main.rs           # Host: test JWT generation, prove, verify
```
