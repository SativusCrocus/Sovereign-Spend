use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tonic::service::Interceptor;
use tonic::{Request, Status};

use crate::proto::SpendCaveat;

type HmacSha256 = Hmac<Sha256>;

pub const CAVEAT_METADATA_KEY: &str = "x-ldk-spend-caveat";
pub const REQUEST_BINDING_METADATA_KEY: &str = "x-ldk-request-binding";
pub const AMOUNT_MSAT_METADATA_KEY: &str = "x-ldk-amount-msat";
pub const FEE_PPM_METADATA_KEY: &str = "x-ldk-fee-ppm";
pub const CLTV_DELTA_METADATA_KEY: &str = "x-ldk-cltv-delta";
pub const DEST_PUBKEY_METADATA_KEY: &str = "x-ldk-dest-pubkey";

#[derive(Debug, Error)]
pub enum CaveatError {
    #[error("invalid caveat token encoding: {0}")]
    InvalidEncoding(String),
    #[error("macaroon HMAC signature verification failed")]
    InvalidSignature,
    #[error("caveat token expired at unix timestamp {expired_at}, current time {now}")]
    Expired { expired_at: i64, now: i64 },
    #[error("caveat token not yet valid (issued at {issued_at}, current time {now})")]
    NotYetValid { issued_at: i64, now: i64 },
    #[error("request binding hash mismatch: expected {expected}, got {actual}")]
    RequestBindingMismatch { expected: String, actual: String },
    #[error("spend budget exceeded: amount ({amount_msat} msat) + max fee ({max_fee_msat} msat) > reserved ({reserved_budget_msat} msat)")]
    BudgetExceeded {
        amount_msat: u64,
        max_fee_msat: u64,
        reserved_budget_msat: u64,
    },
    #[error("routing fee ppm {requested_ppm} exceeds caveat limit {max_ppm}")]
    RoutingFeePpmExceeded { requested_ppm: u64, max_ppm: u64 },
    #[error("CLTV expiry delta {requested_delta} exceeds caveat limit {max_delta}")]
    CltvDeltaExceeded {
        requested_delta: u32,
        max_delta: u32,
    },
    #[error("destination node pubkey {pubkey} is not in allowed_node_pubkeys")]
    DestinationNotAllowed { pubkey: String },
    #[error("arithmetic overflow computing routing fee or total msat")]
    ArithmeticOverflow,
    #[error("macaroon attenuation privilege escalation rejected: {0}")]
    PrivilegeEscalation(String),
    #[error("lightning network mismatch: expected {expected}, invoice/offer indicates {actual}")]
    NetworkMismatch { expected: String, actual: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SerializedCaveat {
    caveat_id: String,
    request_binding_hash: String,
    reserved_budget_msat: u64,
    max_routing_fee_ppm: u64,
    max_cltv_expiry_delta: u32,
    allowed_node_pubkeys: Vec<String>,
    issued_at_unix: i64,
    expires_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MacaroonEnvelope {
    caveat: SerializedCaveat,
    signature_hex: String,
}

impl From<&SpendCaveat> for SerializedCaveat {
    fn from(c: &SpendCaveat) -> Self {
        Self {
            caveat_id: c.caveat_id.clone(),
            request_binding_hash: c.request_binding_hash.clone(),
            reserved_budget_msat: c.reserved_budget_msat,
            max_routing_fee_ppm: c.max_routing_fee_ppm,
            max_cltv_expiry_delta: c.max_cltv_expiry_delta,
            allowed_node_pubkeys: c.allowed_node_pubkeys.clone(),
            issued_at_unix: c.issued_at_unix,
            expires_at_unix: c.expires_at_unix,
        }
    }
}

impl From<SerializedCaveat> for SpendCaveat {
    fn from(c: SerializedCaveat) -> Self {
        Self {
            caveat_id: c.caveat_id,
            request_binding_hash: c.request_binding_hash,
            reserved_budget_msat: c.reserved_budget_msat,
            max_routing_fee_ppm: c.max_routing_fee_ppm,
            max_cltv_expiry_delta: c.max_cltv_expiry_delta,
            allowed_node_pubkeys: c.allowed_node_pubkeys,
            issued_at_unix: c.issued_at_unix,
            expires_at_unix: c.expires_at_unix,
        }
    }
}

/// Computes deterministic SHA-256 request binding hash so a caveat token cannot be replayed
/// against a different invoice, destination, or amount.
pub fn compute_request_binding_hash(
    idempotency_key: &str,
    destination_pubkey: &str,
    amount_msat: u64,
    invoice_or_offer: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(idempotency_key.as_bytes());
    hasher.update(b"|");
    hasher.update(destination_pubkey.as_bytes());
    hasher.update(b"|");
    hasher.update(amount_msat.to_be_bytes());
    hasher.update(b"|");
    hasher.update(invoice_or_offer.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes the worst-case routing fee in millisatoshis using ceiling division:
/// `ceil(amount_msat * max_routing_fee_ppm / 1_000_000)`.
pub fn compute_max_fee_msat(
    amount_msat: u64,
    max_routing_fee_ppm: u64,
) -> Result<u64, CaveatError> {
    let product = (amount_msat as u128)
        .checked_mul(max_routing_fee_ppm as u128)
        .ok_or(CaveatError::ArithmeticOverflow)?;
    let fee = product.div_ceil(1_000_000);
    u64::try_from(fee).map_err(|_| CaveatError::ArithmeticOverflow)
}

fn hmac_chain_step(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key size");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn compute_macaroon_signature(root_key: &[u8], caveat: &SerializedCaveat) -> [u8; 32] {
    let mut sig = hmac_chain_step(root_key, caveat.caveat_id.as_bytes());
    sig = hmac_chain_step(
        &sig,
        format!("request_binding={}", caveat.request_binding_hash).as_bytes(),
    );
    sig = hmac_chain_step(
        &sig,
        format!("reserved_budget_msat={}", caveat.reserved_budget_msat).as_bytes(),
    );
    sig = hmac_chain_step(
        &sig,
        format!("max_routing_fee_ppm={}", caveat.max_routing_fee_ppm).as_bytes(),
    );
    sig = hmac_chain_step(
        &sig,
        format!("max_cltv_expiry_delta={}", caveat.max_cltv_expiry_delta).as_bytes(),
    );
    let mut sorted_pubkeys = caveat.allowed_node_pubkeys.clone();
    sorted_pubkeys.sort();
    sig = hmac_chain_step(
        &sig,
        format!("allowed_node_pubkeys={}", sorted_pubkeys.join(",")).as_bytes(),
    );
    sig = hmac_chain_step(
        &sig,
        format!("issued_at_unix={}", caveat.issued_at_unix).as_bytes(),
    );
    sig = hmac_chain_step(
        &sig,
        format!("expires_at_unix={}", caveat.expires_at_unix).as_bytes(),
    );
    sig
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Mints an HMAC-SHA256 chained macaroon token encapsulating a `SpendCaveat`.
pub fn mint_macaroon_caveat(root_key: &[u8], caveat: &SpendCaveat) -> Result<String, CaveatError> {
    let serialized = SerializedCaveat::from(caveat);
    let sig = compute_macaroon_signature(root_key, &serialized);
    let envelope = MacaroonEnvelope {
        caveat: serialized,
        signature_hex: hex::encode(sig),
    };
    let json =
        serde_json::to_vec(&envelope).map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

/// Verifies a macaroon caveat token's HMAC-SHA256 chain, lifetime window, and optional request binding.
pub fn verify_macaroon_caveat(
    root_key: &[u8],
    token: &str,
    now_unix: i64,
    expected_request_binding: Option<&str>,
) -> Result<SpendCaveat, CaveatError> {
    let raw = URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;
    let envelope: MacaroonEnvelope =
        serde_json::from_slice(&raw).map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;

    let provided_sig = hex::decode(&envelope.signature_hex)
        .map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;
    let expected_sig = compute_macaroon_signature(root_key, &envelope.caveat);
    if !constant_time_eq(&provided_sig, &expected_sig) {
        return Err(CaveatError::InvalidSignature);
    }

    if now_unix > envelope.caveat.expires_at_unix {
        return Err(CaveatError::Expired {
            expired_at: envelope.caveat.expires_at_unix,
            now: now_unix,
        });
    }
    if now_unix + 5 < envelope.caveat.issued_at_unix {
        return Err(CaveatError::NotYetValid {
            issued_at: envelope.caveat.issued_at_unix,
            now: now_unix,
        });
    }

    if let Some(expected) = expected_request_binding {
        if !constant_time_eq(
            expected.as_bytes(),
            envelope.caveat.request_binding_hash.as_bytes(),
        ) {
            return Err(CaveatError::RequestBindingMismatch {
                expected: expected.to_string(),
                actual: envelope.caveat.request_binding_hash,
            });
        }
    }

    Ok(SpendCaveat::from(envelope.caveat))
}

/// Enforces satoshi + routing fee ppm, CLTV delta, and destination pubkey allowlist caveats.
pub fn verify_spend_bounds(
    amount_msat: u64,
    requested_fee_ppm: u64,
    requested_cltv_delta: u32,
    destination_pubkey: &str,
    caveat: &SpendCaveat,
) -> Result<u64, CaveatError> {
    if requested_fee_ppm > caveat.max_routing_fee_ppm {
        return Err(CaveatError::RoutingFeePpmExceeded {
            requested_ppm: requested_fee_ppm,
            max_ppm: caveat.max_routing_fee_ppm,
        });
    }
    if requested_cltv_delta > caveat.max_cltv_expiry_delta {
        return Err(CaveatError::CltvDeltaExceeded {
            requested_delta: requested_cltv_delta,
            max_delta: caveat.max_cltv_expiry_delta,
        });
    }
    if !caveat.allowed_node_pubkeys.is_empty()
        && !caveat
            .allowed_node_pubkeys
            .iter()
            .any(|p| p == destination_pubkey)
    {
        return Err(CaveatError::DestinationNotAllowed {
            pubkey: destination_pubkey.to_string(),
        });
    }

    let max_fee_msat = compute_max_fee_msat(amount_msat, requested_fee_ppm)?;
    let total_msat = amount_msat
        .checked_add(max_fee_msat)
        .ok_or(CaveatError::ArithmeticOverflow)?;
    if total_msat > caveat.reserved_budget_msat {
        return Err(CaveatError::BudgetExceeded {
            amount_msat,
            max_fee_msat,
            reserved_budget_msat: caveat.reserved_budget_msat,
        });
    }
    Ok(total_msat)
}

/// `tonic` gRPC interceptor validating short-lived request-bound spend caveats on every RPC.
#[derive(Clone)]
pub struct SpendGuardInterceptor {
    root_key: Vec<u8>,
}

impl SpendGuardInterceptor {
    pub fn new(root_key: impl Into<Vec<u8>>) -> Self {
        Self {
            root_key: root_key.into(),
        }
    }
}

#[allow(clippy::result_large_err)]
impl Interceptor for SpendGuardInterceptor {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        let token = req
            .metadata()
            .get(CAVEAT_METADATA_KEY)
            .ok_or_else(|| Status::unauthenticated("missing x-ldk-spend-caveat metadata"))?
            .to_str()
            .map_err(|_| Status::unauthenticated("non-ASCII x-ldk-spend-caveat metadata"))?
            .to_string();

        let expected_binding = req
            .metadata()
            .get(REQUEST_BINDING_METADATA_KEY)
            .map(|v| {
                v.to_str()
                    .map(str::to_string)
                    .map_err(|_| Status::invalid_argument("non-ASCII x-ldk-request-binding"))
            })
            .transpose()?;

        let now = Utc::now().timestamp();
        let caveat =
            verify_macaroon_caveat(&self.root_key, &token, now, expected_binding.as_deref())
                .map_err(|e| Status::permission_denied(format!("spend caveat rejected: {e}")))?;

        // If payment parameters are supplied in gRPC metadata, enforce bounds immediately in the interceptor.
        if let Some(amount_val) = req.metadata().get(AMOUNT_MSAT_METADATA_KEY) {
            let amount_msat: u64 = amount_val
                .to_str()
                .map_err(|_| Status::invalid_argument("invalid x-ldk-amount-msat"))?
                .parse()
                .map_err(|_| Status::invalid_argument("x-ldk-amount-msat must be u64"))?;

            let fee_ppm: u64 = req
                .metadata()
                .get(FEE_PPM_METADATA_KEY)
                .map(|v| {
                    v.to_str()
                        .map_err(|_| Status::invalid_argument("invalid x-ldk-fee-ppm"))
                        .and_then(|s| {
                            s.parse::<u64>()
                                .map_err(|_| Status::invalid_argument("x-ldk-fee-ppm must be u64"))
                        })
                })
                .transpose()?
                .unwrap_or(0);

            let cltv_delta: u32 = req
                .metadata()
                .get(CLTV_DELTA_METADATA_KEY)
                .map(|v| {
                    v.to_str()
                        .map_err(|_| Status::invalid_argument("invalid x-ldk-cltv-delta"))
                        .and_then(|s| {
                            s.parse::<u32>().map_err(|_| {
                                Status::invalid_argument("x-ldk-cltv-delta must be u32")
                            })
                        })
                })
                .transpose()?
                .unwrap_or(0);

            let dest_pubkey = req
                .metadata()
                .get(DEST_PUBKEY_METADATA_KEY)
                .map(|v| {
                    v.to_str()
                        .map(str::to_string)
                        .map_err(|_| Status::invalid_argument("invalid x-ldk-dest-pubkey"))
                })
                .transpose()?
                .unwrap_or_default();

            verify_spend_bounds(amount_msat, fee_ppm, cltv_delta, &dest_pubkey, &caveat)
                .map_err(|e| Status::permission_denied(format!("spend bounds rejected: {e}")))?;
        }

        req.extensions_mut().insert(caveat);
        Ok(req)
    }
}

/// Lightning network binding for BOLT11 / BOLT12 invoice prefix validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LightningNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl LightningNetwork {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }
}

/// Validates that a BOLT11 invoice (`lnbc`, `lntb`, `lntbs`, `lnbcrt`) or BOLT12 offer/invoice
/// (`lno1`, `lni1`) matches the expected Lightning network so a testnet caveat can never pay mainnet.
pub fn validate_invoice_network(
    invoice_or_offer: &str,
    expected: LightningNetwork,
) -> Result<(), CaveatError> {
    let lower = invoice_or_offer.trim().to_ascii_lowercase();
    let lower = lower.strip_prefix("lightning:").unwrap_or(&lower);

    // BOLT12 offers/invoices are network-agnostic at the HRP prefix (`lno1` / `lni1`)
    if lower.starts_with("lno1") || lower.starts_with("lni1") {
        return Ok(());
    }

    let detected = if lower.starts_with("lnbcrt") {
        LightningNetwork::Regtest
    } else if lower.starts_with("lntbs") {
        LightningNetwork::Signet
    } else if lower.starts_with("lntb") {
        LightningNetwork::Testnet
    } else if lower.starts_with("lnbc") {
        LightningNetwork::Mainnet
    } else {
        return Err(CaveatError::InvalidEncoding(
            "unrecognized BOLT11/BOLT12 invoice or offer prefix".to_string(),
        ));
    };

    if detected != expected {
        return Err(CaveatError::NetworkMismatch {
            expected: expected.as_str().to_string(),
            actual: detected.as_str().to_string(),
        });
    }
    Ok(())
}

/// Attenuation restriction appended by a delegating parent agent without holding the root secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttenuationRestriction {
    pub max_budget_msat: Option<u64>,
    pub max_routing_fee_ppm: Option<u64>,
    pub max_cltv_expiry_delta: Option<u32>,
    pub allowed_node_pubkeys: Option<Vec<String>>,
    pub expires_at_unix: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AttenuatedMacaroonEnvelope {
    root_caveat: SerializedCaveat,
    #[serde(default)]
    attenuations: Vec<AttenuationRestriction>,
    signature_hex: String,
}

/// Attenuates an existing root or previously-attenuated macaroon token offline (zero root secret required)
/// using standard Macaroon HMAC chaining: `sig_{k} = HMAC-SHA256(sig_{k-1}, canonical(restriction_k))`.
pub fn attenuate_macaroon_caveat(
    parent_token: &str,
    restriction: AttenuationRestriction,
) -> Result<String, CaveatError> {
    let raw = URL_SAFE_NO_PAD
        .decode(parent_token.trim())
        .map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;

    let mut env: AttenuatedMacaroonEnvelope =
        if let Ok(existing) = serde_json::from_slice::<AttenuatedMacaroonEnvelope>(&raw) {
            existing
        } else {
            let root: MacaroonEnvelope = serde_json::from_slice(&raw)
                .map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;
            AttenuatedMacaroonEnvelope {
                root_caveat: root.caveat,
                attenuations: Vec::new(),
                signature_hex: root.signature_hex,
            }
        };

    let prev_sig = hex::decode(&env.signature_hex)
        .map_err(|e| CaveatError::InvalidEncoding(format!("invalid signature hex: {e}")))?;
    let restriction_bytes = serde_json::to_vec(&restriction)
        .map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;

    let mut step_payload =
        Vec::with_capacity(b"ldk-spendguard:attenuate:v1:".len() + restriction_bytes.len());
    step_payload.extend_from_slice(b"ldk-spendguard:attenuate:v1:");
    step_payload.extend_from_slice(&restriction_bytes);
    let next_sig = hmac_chain_step(&prev_sig, &step_payload);

    env.attenuations.push(restriction);
    env.signature_hex = hex::encode(next_sig);

    let encoded =
        serde_json::to_vec(&env).map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(encoded))
}

/// Verifies a root or multi-hop attenuated macaroon token against `root_secret`, enforcing
/// strict monotonic narrowing at every delegation hop (any privilege escalation is rejected).
pub fn verify_attenuated_macaroon_caveat(
    root_secret: &[u8],
    token: &str,
    expected_request_binding: &str,
    now_unix: i64,
) -> Result<SpendCaveat, CaveatError> {
    let raw = URL_SAFE_NO_PAD
        .decode(token.trim())
        .map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;

    // Fast path: root-only MacaroonEnvelope
    if let Ok(root_only) = serde_json::from_slice::<MacaroonEnvelope>(&raw) {
        let _ = root_only;
        return verify_macaroon_caveat(
            root_secret,
            token,
            now_unix,
            Some(expected_request_binding),
        );
    }

    let env: AttenuatedMacaroonEnvelope =
        serde_json::from_slice(&raw).map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;

    // 1. Recompute root HMAC-SHA256 tag using identical root Macaroon derivation
    let mut chain_sig = compute_macaroon_signature(root_secret, &env.root_caveat);

    // 2. Fold each attenuation hop in order and enforce strict monotonic narrowing
    let mut effective: SpendCaveat = env.root_caveat.into();
    for (hop_idx, r) in env.attenuations.iter().enumerate() {
        let r_bytes =
            serde_json::to_vec(r).map_err(|e| CaveatError::InvalidEncoding(e.to_string()))?;
        let mut step_payload =
            Vec::with_capacity(b"ldk-spendguard:attenuate:v1:".len() + r_bytes.len());
        step_payload.extend_from_slice(b"ldk-spendguard:attenuate:v1:");
        step_payload.extend_from_slice(&r_bytes);
        chain_sig = hmac_chain_step(&chain_sig, &step_payload);

        if let Some(b) = r.max_budget_msat {
            if b > effective.reserved_budget_msat {
                return Err(CaveatError::PrivilegeEscalation(format!(
                    "hop {hop_idx}: budget {b} > parent {}",
                    effective.reserved_budget_msat
                )));
            }
            effective.reserved_budget_msat = b;
        }
        if let Some(ppm) = r.max_routing_fee_ppm {
            if ppm > effective.max_routing_fee_ppm {
                return Err(CaveatError::PrivilegeEscalation(format!(
                    "hop {hop_idx}: fee ppm {ppm} > parent {}",
                    effective.max_routing_fee_ppm
                )));
            }
            effective.max_routing_fee_ppm = ppm;
        }
        if let Some(cltv) = r.max_cltv_expiry_delta {
            if cltv > effective.max_cltv_expiry_delta {
                return Err(CaveatError::PrivilegeEscalation(format!(
                    "hop {hop_idx}: cltv {cltv} > parent {}",
                    effective.max_cltv_expiry_delta
                )));
            }
            effective.max_cltv_expiry_delta = cltv;
        }
        if let Some(exp) = r.expires_at_unix {
            if exp > effective.expires_at_unix {
                return Err(CaveatError::PrivilegeEscalation(format!(
                    "hop {hop_idx}: expiry {exp} > parent {}",
                    effective.expires_at_unix
                )));
            }
            effective.expires_at_unix = exp;
        }
        if let Some(ref pubkeys) = r.allowed_node_pubkeys {
            if !effective.allowed_node_pubkeys.is_empty() {
                for pk in pubkeys {
                    if !effective.allowed_node_pubkeys.contains(pk) {
                        return Err(CaveatError::PrivilegeEscalation(format!(
                            "hop {hop_idx}: pubkey '{pk}' not allowed by parent caveat"
                        )));
                    }
                }
            }
            effective.allowed_node_pubkeys = pubkeys.clone();
        }
    }

    // 3. Constant-time compare final chained signature
    let provided_sig = hex::decode(&env.signature_hex)
        .map_err(|e| CaveatError::InvalidEncoding(format!("invalid signature hex: {e}")))?;
    if !constant_time_eq(&provided_sig, &chain_sig) {
        return Err(CaveatError::InvalidSignature);
    }

    // 4. Verify time bounds and request binding hash
    if now_unix < effective.issued_at_unix {
        return Err(CaveatError::NotYetValid {
            issued_at: effective.issued_at_unix,
            now: now_unix,
        });
    }
    if now_unix > effective.expires_at_unix {
        return Err(CaveatError::Expired {
            expired_at: effective.expires_at_unix,
            now: now_unix,
        });
    }
    if effective.request_binding_hash != expected_request_binding {
        return Err(CaveatError::RequestBindingMismatch {
            expected: expected_request_binding.to_string(),
            actual: effective.request_binding_hash,
        });
    }

    Ok(effective)
}
