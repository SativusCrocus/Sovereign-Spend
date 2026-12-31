use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::macaroon_caveat::{
    compute_request_binding_hash, mint_macaroon_caveat, verify_spend_bounds, CaveatError,
};
use crate::proto::SpendCaveat;
use crate::wal_outbox::{WalError, WalOutbox};

#[derive(Debug, Error)]
pub enum PolicyHookError {
    #[error("WAL outbox error: {0}")]
    Wal(#[from] WalError),
    #[error("caveat error: {0}")]
    Caveat(#[from] CaveatError),
}

/// Payment intent supplied by an `OI-Kit` or `ACP` host before signing/dispatching a Lightning payment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentIntent {
    pub idempotency_key: String,
    pub destination_pubkey: String,
    pub amount_msat: u64,
    pub max_routing_fee_ppm: u64,
    pub cltv_expiry_delta: u32,
    pub invoice_or_offer: String,
    pub memo: Option<String>,
}

/// Non-custodial policy decision returned to an `OI-Kit` / `ACP` host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PolicyDecision {
    Approved {
        payment_id: String,
        caveat_token: String,
        reserved_msat: u64,
    },
    Rejected {
        reason: String,
    },
}

/// Non-custodial `OI-Kit` / `ACP` spending policy hook trait.
/// Never holds private keys, preimages, or funds—only enforces execution-boundary spend policies
/// and durable outbox state transitions.
#[async_trait]
pub trait SpendingPolicyHook: Send + Sync {
    async fn evaluate_payment(
        &self,
        intent: &PaymentIntent,
    ) -> Result<PolicyDecision, PolicyHookError>;

    async fn on_payment_dispatched(&self, payment_id: &str) -> Result<(), PolicyHookError>;

    async fn on_payment_settled(
        &self,
        payment_id: &str,
        settled_msat: u64,
        fee_paid_msat: u64,
    ) -> Result<(), PolicyHookError>;

    async fn on_payment_failed(
        &self,
        payment_id: &str,
        reason: &str,
    ) -> Result<(), PolicyHookError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendPolicyConfig {
    pub total_budget_cap_msat: u64,
    pub max_single_payment_msat: u64,
    pub max_routing_fee_ppm: u64,
    pub max_cltv_expiry_delta: u32,
    pub allowed_node_pubkeys: Vec<String>,
    pub caveat_ttl_secs: i64,
}

/// Concrete `SpendingPolicyHook` backed by `WalOutbox` and HMAC-SHA256 chained `SpendCaveat` tokens.
pub struct SqliteWalPolicyHook {
    outbox: WalOutbox,
    config: SpendPolicyConfig,
    macaroon_root_key: Vec<u8>,
}

impl SqliteWalPolicyHook {
    pub fn new(
        outbox: WalOutbox,
        config: SpendPolicyConfig,
        macaroon_root_key: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            outbox,
            config,
            macaroon_root_key: macaroon_root_key.into(),
        }
    }

    pub fn outbox(&self) -> &WalOutbox {
        &self.outbox
    }
}

#[async_trait]
impl SpendingPolicyHook for SqliteWalPolicyHook {
    async fn evaluate_payment(
        &self,
        intent: &PaymentIntent,
    ) -> Result<PolicyDecision, PolicyHookError> {
        if intent.amount_msat > self.config.max_single_payment_msat {
            return Ok(PolicyDecision::Rejected {
                reason: format!(
                    "amount {} msat exceeds max_single_payment_msat {}",
                    intent.amount_msat, self.config.max_single_payment_msat
                ),
            });
        }

        let now = Utc::now().timestamp();
        let binding_hash = compute_request_binding_hash(
            &intent.idempotency_key,
            &intent.destination_pubkey,
            intent.amount_msat,
            &intent.invoice_or_offer,
        );

        // Pre-validate spend bounds against policy ceiling before reserving WAL budget.
        let policy_caveat_template = SpendCaveat {
            caveat_id: Uuid::new_v4().to_string(),
            request_binding_hash: binding_hash.clone(),
            reserved_budget_msat: self.config.max_single_payment_msat,
            max_routing_fee_ppm: self.config.max_routing_fee_ppm,
            max_cltv_expiry_delta: self.config.max_cltv_expiry_delta,
            allowed_node_pubkeys: self.config.allowed_node_pubkeys.clone(),
            issued_at_unix: now,
            expires_at_unix: now + self.config.caveat_ttl_secs.max(1),
        };

        if let Err(err) = verify_spend_bounds(
            intent.amount_msat,
            intent.max_routing_fee_ppm,
            intent.cltv_expiry_delta,
            &intent.destination_pubkey,
            &policy_caveat_template,
        ) {
            return Ok(PolicyDecision::Rejected {
                reason: err.to_string(),
            });
        }

        let entry = match self.outbox.reserve_payment(
            &intent.idempotency_key,
            &intent.destination_pubkey,
            intent.amount_msat,
            intent.max_routing_fee_ppm,
            self.config.total_budget_cap_msat,
        ) {
            Ok(e) => e,
            Err(WalError::BudgetExceeded { .. })
            | Err(WalError::DuplicateInFlightOrSettled { .. }) => {
                return Ok(PolicyDecision::Rejected {
                    reason:
                        "WAL budget cap exceeded or duplicate in-flight/settled idempotency key"
                            .to_string(),
                });
            }
            Err(other) => return Err(PolicyHookError::Wal(other)),
        };

        let exact_caveat = SpendCaveat {
            reserved_budget_msat: entry.reserved_msat,
            ..policy_caveat_template
        };
        let token = mint_macaroon_caveat(&self.macaroon_root_key, &exact_caveat)?;

        Ok(PolicyDecision::Approved {
            payment_id: entry.payment_id,
            caveat_token: token,
            reserved_msat: entry.reserved_msat,
        })
    }

    async fn on_payment_dispatched(&self, payment_id: &str) -> Result<(), PolicyHookError> {
        self.outbox.mark_paying(payment_id)?;
        Ok(())
    }

    async fn on_payment_settled(
        &self,
        payment_id: &str,
        settled_msat: u64,
        fee_paid_msat: u64,
    ) -> Result<(), PolicyHookError> {
        self.outbox
            .mark_settled(payment_id, settled_msat, fee_paid_msat)?;
        Ok(())
    }

    async fn on_payment_failed(
        &self,
        payment_id: &str,
        reason: &str,
    ) -> Result<(), PolicyHookError> {
        self.outbox.mark_failed_auto(payment_id, reason)?;
        Ok(())
    }
}
