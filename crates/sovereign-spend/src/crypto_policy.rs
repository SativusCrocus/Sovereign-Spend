use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use thiserror::Error;

const POLICY_SIG_DOMAIN: &[u8] = b"sovereign-spend-policy-v1:";

#[derive(Debug, Error)]
pub enum CryptoPolicyError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid key encoding: {0}")]
    InvalidKey(String),
    #[error("invalid signature encoding: {0}")]
    InvalidSignature(String),
    #[error(
        "Ed25519 policy signature verification failed — policy.toml may have been tampered with"
    )]
    VerificationFailed,
}

pub struct GeneratedKeypair {
    pub secret_key_b64: String,
    pub public_key_b64: String,
}

/// Generates a fresh Ed25519 keypair for signing `policy.toml` files.
pub fn generate_ed25519_keypair() -> GeneratedKeypair {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    GeneratedKeypair {
        secret_key_b64: STANDARD.encode(signing_key.to_bytes()),
        public_key_b64: STANDARD.encode(verifying_key.to_bytes()),
    }
}

/// Writes an Ed25519 keypair to disk, enforcing `0600` permissions on the secret key on Unix.
pub fn write_keypair_files<P: AsRef<Path>, Q: AsRef<Path>>(
    secret_path: P,
    public_path: Q,
) -> Result<GeneratedKeypair, CryptoPolicyError> {
    let kp = generate_ed25519_keypair();
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut secret = options.open(secret_path)?;
    writeln!(secret, "{}", kp.secret_key_b64)?;
    secret.sync_all()?;
    let mut public = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(public_path)?;
    writeln!(public, "{}", kp.public_key_b64)?;
    Ok(kp)
}

fn policy_signing_message(policy_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(POLICY_SIG_DOMAIN);
    hasher.update(policy_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Signs raw `policy.toml` bytes with an Ed25519 secret key (base64-encoded 32 bytes).
pub fn sign_policy_bytes(
    policy_bytes: &[u8],
    secret_key_b64: &str,
) -> Result<String, CryptoPolicyError> {
    let sk_bytes = STANDARD
        .decode(secret_key_b64.trim())
        .map_err(|e| CryptoPolicyError::InvalidKey(e.to_string()))?;
    let sk_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| CryptoPolicyError::InvalidKey("expected 32-byte Ed25519 secret key".into()))?;
    let signing_key = SigningKey::from_bytes(&sk_arr);
    let msg = policy_signing_message(policy_bytes);
    let sig = signing_key.sign(&msg);
    Ok(STANDARD.encode(sig.to_bytes()))
}

/// Verifies raw `policy.toml` bytes against a detached base64 Ed25519 signature and public key.
pub fn verify_policy_bytes(
    policy_bytes: &[u8],
    signature_b64: &str,
    public_key_b64: &str,
) -> Result<(), CryptoPolicyError> {
    let pk_bytes = STANDARD
        .decode(public_key_b64.trim())
        .map_err(|e| CryptoPolicyError::InvalidKey(e.to_string()))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| CryptoPolicyError::InvalidKey("expected 32-byte Ed25519 public key".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| CryptoPolicyError::InvalidKey(e.to_string()))?;

    let sig_bytes = STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| CryptoPolicyError::InvalidSignature(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        CryptoPolicyError::InvalidSignature("expected 64-byte Ed25519 signature".into())
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    let msg = policy_signing_message(policy_bytes);
    verifying_key
        .verify(&msg, &signature)
        .map_err(|_| CryptoPolicyError::VerificationFailed)
}

/// Generates a cryptographically secure 32-byte hex admin bearer token.
pub fn generate_admin_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Constant-time comparison for Bearer admin tokens.
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
