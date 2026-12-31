//! `ldk-spendguard`: Non-custodial, 100% Apache-2.0 spend caveats, durable SQLite WAL
//! event reconciliation, live `tonic` gRPC service, and `OI-Kit` / `ACP` `SpendingPolicyHook`.

#[allow(clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("ldk_server.v1");
}

pub mod grpc_service;
pub mod macaroon_caveat;
pub mod oi_policy;
pub mod wal_outbox;

pub use grpc_service::LdkSpendGuardGrpcServer;
pub use macaroon_caveat::{
    attenuate_macaroon_caveat, compute_max_fee_msat, compute_request_binding_hash,
    mint_macaroon_caveat, validate_invoice_network, verify_attenuated_macaroon_caveat,
    verify_macaroon_caveat, verify_spend_bounds, AttenuationRestriction, CaveatError,
    LightningNetwork, SpendGuardInterceptor,
};
pub use oi_policy::{
    PaymentIntent, PolicyDecision, PolicyHookError, SpendPolicyConfig, SpendingPolicyHook,
    SqliteWalPolicyHook,
};
pub use wal_outbox::{
    OutboxEntry, PayerProofRecord, PaymentState, ReconciliationReport, WalError, WalOutbox,
};
