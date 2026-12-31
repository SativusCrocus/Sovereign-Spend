use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::crypto_policy::CryptoPolicyError;
use crate::ledger::{canonical_json_string, LedgerRow, GENESIS_HASH};

#[derive(Debug, Error)]
pub enum AuditProofError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoPolicyError),
    #[error("invalid ed25519 signature or key: {0}")]
    Signature(String),
    #[error("invalid merkle index {index} for tree of size {tree_size}")]
    IndexOutOfRange { index: usize, tree_size: usize },
    #[error("checkpoint mismatch: {0}")]
    CheckpointMismatch(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingSide {
    Left,
    Right,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub side: SiblingSide,
    pub hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub leaf_entry_hash: String,
    pub merkle_root: String,
    pub steps: Vec<MerkleProofStep>,
}

/// Ed25519-signed ledger checkpoint (Signed Tree Head) for external WORM/auditor verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedLedgerCheckpoint {
    pub version: String,
    pub entry_count: u64,
    pub max_seq: i64,
    pub head_hash: String,
    pub merkle_root: String,
    pub timestamp_utc: String,
    pub public_key_b64: String,
    pub signature_b64: String,
}

/// RFC 6962 domain-separated leaf hash: SHA256(0x00 || leaf_bytes).
fn hash_leaf(entry_hash_hex: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(entry_hash_hex.as_bytes());
    hasher.finalize().into()
}

/// RFC 6962 domain-separated internal node hash: SHA256(0x01 || left || right).
fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Computes the deterministic SHA-256 Merkle root over an ordered slice of ledger `entry_hash` values.
pub fn compute_merkle_root(entry_hashes: &[String]) -> String {
    if entry_hashes.is_empty() {
        return GENESIS_HASH.to_string();
    }
    let mut level: Vec<[u8; 32]> = entry_hashes.iter().map(|h| hash_leaf(h)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(hash_node(&level[i], &level[i + 1]));
            } else {
                // Promote odd trailing node with domain-separated self-pair
                next.push(hash_node(&level[i], &level[i]));
            }
            i += 2;
        }
        level = next;
    }
    hex::encode(level[0])
}

/// Generates an O(log N) Merkle inclusion proof for `leaf_index` (0-based).
pub fn generate_inclusion_proof(
    entry_hashes: &[String],
    leaf_index: usize,
) -> Result<MerkleInclusionProof, AuditProofError> {
    if leaf_index >= entry_hashes.len() {
        return Err(AuditProofError::IndexOutOfRange {
            index: leaf_index,
            tree_size: entry_hashes.len(),
        });
    }
    let mut level: Vec<[u8; 32]> = entry_hashes.iter().map(|h| hash_leaf(h)).collect();
    let mut idx = leaf_index;
    let mut steps = Vec::new();

    while level.len() > 1 {
        let sibling_idx = if idx.is_multiple_of(2) {
            if idx + 1 < level.len() {
                idx + 1
            } else {
                idx
            }
        } else {
            idx - 1
        };
        let side = if idx.is_multiple_of(2) {
            SiblingSide::Right
        } else {
            SiblingSide::Left
        };
        steps.push(MerkleProofStep {
            side,
            hash_hex: hex::encode(level[sibling_idx]),
        });

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(hash_node(&level[i], &level[i + 1]));
            } else {
                next.push(hash_node(&level[i], &level[i]));
            }
            i += 2;
        }
        level = next;
        idx /= 2;
    }

    Ok(MerkleInclusionProof {
        leaf_index,
        tree_size: entry_hashes.len(),
        leaf_entry_hash: entry_hashes[leaf_index].clone(),
        merkle_root: hex::encode(level[0]),
        steps,
    })
}

/// Verifies an O(log N) Merkle inclusion proof against an expected root.
pub fn verify_inclusion_proof(proof: &MerkleInclusionProof) -> bool {
    let mut current = hash_leaf(&proof.leaf_entry_hash);
    for step in &proof.steps {
        let Ok(bytes) = hex::decode(&step.hash_hex) else {
            return false;
        };
        let Ok(sibling): Result<[u8; 32], _> = bytes.try_into() else {
            return false;
        };
        current = match step.side {
            SiblingSide::Left => hash_node(&sibling, &current),
            SiblingSide::Right => hash_node(&current, &sibling),
        };
    }
    hex::encode(current) == proof.merkle_root
}

fn checkpoint_signing_payload(
    version: &str,
    entry_count: u64,
    max_seq: i64,
    head_hash: &str,
    merkle_root: &str,
    timestamp_utc: &str,
) -> String {
    canonical_json_string(&serde_json::json!({
        "version": version,
        "entry_count": entry_count,
        "max_seq": max_seq,
        "head_hash": head_hash,
        "merkle_root": merkle_root,
        "timestamp_utc": timestamp_utc,
    }))
}

/// Signs a ledger checkpoint (Signed Tree Head) using the operator's Ed25519 secret key.
pub fn sign_ledger_checkpoint(
    rows: &[LedgerRow],
    secret_key_b64: &str,
) -> Result<SignedLedgerCheckpoint, AuditProofError> {
    let raw = BASE64_STD
        .decode(secret_key_b64.trim())
        .map_err(|e| AuditProofError::Signature(format!("invalid secret key base64: {e}")))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| AuditProofError::Signature("secret key must be 32 bytes".to_string()))?;
    let signing_key = SigningKey::from_bytes(&bytes);
    let verifying_key = signing_key.verifying_key();

    let hashes: Vec<String> = rows.iter().map(|r| r.entry_hash.clone()).collect();
    let merkle_root = compute_merkle_root(&hashes);
    let max_seq = rows.last().map(|r| r.seq).unwrap_or(0);
    let head_hash = rows
        .last()
        .map(|r| r.entry_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());
    let timestamp_utc = Utc::now().to_rfc3339();
    let version = "1.0".to_string();

    let payload = checkpoint_signing_payload(
        &version,
        rows.len() as u64,
        max_seq,
        &head_hash,
        &merkle_root,
        &timestamp_utc,
    );
    let sig = signing_key.sign(payload.as_bytes());

    Ok(SignedLedgerCheckpoint {
        version,
        entry_count: rows.len() as u64,
        max_seq,
        head_hash,
        merkle_root,
        timestamp_utc,
        public_key_b64: BASE64_STD.encode(verifying_key.to_bytes()),
        signature_b64: BASE64_STD.encode(sig.to_bytes()),
    })
}

/// Verifies both the Ed25519 signature of a checkpoint and its consistency with the live ledger rows.
pub fn verify_ledger_checkpoint(
    checkpoint: &SignedLedgerCheckpoint,
    rows: &[LedgerRow],
    expected_pubkey_b64: &str,
) -> Result<(), AuditProofError> {
    if checkpoint.public_key_b64.trim() != expected_pubkey_b64.trim() {
        return Err(AuditProofError::CheckpointMismatch(
            "checkpoint public_key_b64 does not match expected key".to_string(),
        ));
    }
    let pk_raw = BASE64_STD
        .decode(expected_pubkey_b64.trim())
        .map_err(|e| AuditProofError::Signature(format!("invalid pubkey base64: {e}")))?;
    let pk_bytes: [u8; 32] = pk_raw
        .try_into()
        .map_err(|_| AuditProofError::Signature("pubkey must be 32 bytes".to_string()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| AuditProofError::Signature(e.to_string()))?;

    let sig_raw = BASE64_STD
        .decode(checkpoint.signature_b64.trim())
        .map_err(|e| AuditProofError::Signature(format!("invalid signature base64: {e}")))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| AuditProofError::Signature("signature must be 64 bytes".to_string()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let payload = checkpoint_signing_payload(
        &checkpoint.version,
        checkpoint.entry_count,
        checkpoint.max_seq,
        &checkpoint.head_hash,
        &checkpoint.merkle_root,
        &checkpoint.timestamp_utc,
    );
    verifying_key
        .verify(payload.as_bytes(), &sig)
        .map_err(|e| AuditProofError::Signature(format!("ed25519 verification failed: {e}")))?;

    // Prefix consistency check: live ledger must contain at least `entry_count` rows
    // whose first `entry_count` entries reproduce the exact signed Merkle root and head hash.
    if (rows.len() as u64) < checkpoint.entry_count {
        return Err(AuditProofError::CheckpointMismatch(format!(
            "ledger truncated: has {} rows, checkpoint signed {} rows",
            rows.len(),
            checkpoint.entry_count
        )));
    }
    let prefix = &rows[..(checkpoint.entry_count as usize)];
    let prefix_hashes: Vec<String> = prefix.iter().map(|r| r.entry_hash.clone()).collect();
    let computed_root = compute_merkle_root(&prefix_hashes);
    if computed_root != checkpoint.merkle_root {
        return Err(AuditProofError::CheckpointMismatch(format!(
            "merkle root mismatch: expected {}, computed {computed_root}",
            checkpoint.merkle_root
        )));
    }
    let computed_head = prefix
        .last()
        .map(|r| r.entry_hash.as_str())
        .unwrap_or(GENESIS_HASH);
    if computed_head != checkpoint.head_hash {
        return Err(AuditProofError::CheckpointMismatch(format!(
            "head hash mismatch: expected {}, computed {computed_head}",
            checkpoint.head_hash
        )));
    }
    Ok(())
}
