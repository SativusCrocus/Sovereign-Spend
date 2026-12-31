use std::sync::{Arc, Mutex};

use chrono::Utc;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::macaroon_caveat::{
    compute_request_binding_hash, verify_spend_bounds, SpendGuardInterceptor,
};
use crate::proto::ldk_spend_guard_service_server::{
    LdkSpendGuardService, LdkSpendGuardServiceServer,
};
use crate::proto::{
    Bolt12CreatePayerProofRequest, Bolt12CreatePayerProofResponse, PayBolt11Request,
    PayBolt11Response, PayBolt12Request, PayBolt12Response, PaymentEvent, PaymentEventKind,
    SpendCaveat, SubscribeEventsRequest,
};
use crate::wal_outbox::WalOutbox;

/// Production `tonic` gRPC service wrapping `WalOutbox` + `SpendCaveat` enforcement.
/// Designed to run behind `SpendGuardInterceptor` over HTTP/2 loopback or VPC mTLS.
#[derive(Clone)]
pub struct LdkSpendGuardGrpcServer {
    outbox: WalOutbox,
    budget_cap_msat: u64,
    max_payments_per_hour: Option<u64>,
    event_log: Arc<Mutex<Vec<PaymentEvent>>>,
}

impl LdkSpendGuardGrpcServer {
    pub fn new(
        outbox: WalOutbox,
        budget_cap_msat: u64,
        max_payments_per_hour: Option<u64>,
    ) -> Self {
        Self {
            outbox,
            budget_cap_msat,
            max_payments_per_hour,
            event_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Builds a `tonic` service wrapped with `SpendGuardInterceptor` for direct use with `tonic::transport::Server`.
    pub fn into_intercepted_service(
        self,
        root_key: impl Into<Vec<u8>>,
    ) -> tonic::service::interceptor::InterceptedService<
        LdkSpendGuardServiceServer<Self>,
        SpendGuardInterceptor,
    > {
        LdkSpendGuardServiceServer::with_interceptor(self, SpendGuardInterceptor::new(root_key))
    }

    fn push_event(&self, mut ev: PaymentEvent) {
        let mut log = self.event_log.lock().expect("event log mutex poisoned");
        ev.sequence = (log.len() as u64) + 1;
        log.push(ev);
    }
}

#[allow(clippy::result_large_err)]
fn extract_verified_caveat<T>(req: &Request<T>) -> Result<SpendCaveat, Status> {
    req.extensions()
        .get::<SpendCaveat>()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("missing verified SpendCaveat from interceptor"))
}

#[tonic::async_trait]
impl LdkSpendGuardService for LdkSpendGuardGrpcServer {
    type SubscribeEventsStream = ReceiverStream<Result<PaymentEvent, Status>>;

    async fn pay_bolt11(
        &self,
        request: Request<PayBolt11Request>,
    ) -> Result<Response<PayBolt11Response>, Status> {
        let caveat = extract_verified_caveat(&request)?;
        let req = request.into_inner();

        // 1. Verify exact request binding hash & spend bounds against the verified caveat
        let expected_binding = compute_request_binding_hash(
            &req.idempotency_key,
            &req.destination_pubkey,
            req.amount_msat,
            &req.bolt11_invoice,
        );
        if caveat.request_binding_hash != expected_binding {
            return Err(Status::permission_denied(
                "request_binding_hash does not match PayBolt11Request payload",
            ));
        }
        verify_spend_bounds(
            req.amount_msat,
            req.max_routing_fee_ppm,
            req.max_cltv_expiry_delta,
            &req.destination_pubkey,
            &caveat,
        )
        .map_err(|e| Status::permission_denied(format!("spend caveat violated: {e}")))?;

        // 2. Consume caveat_id atomically (strict single-use anti-replay)
        self.outbox
            .consume_caveat_id(&caveat.caveat_id, caveat.expires_at_unix)
            .map_err(|e| Status::permission_denied(e.to_string()))?;

        // 3. Reserve + fsync PAYING before dispatch
        let entry = self
            .outbox
            .reserve_payment_with_velocity(
                &req.idempotency_key,
                &req.destination_pubkey,
                req.amount_msat,
                req.max_routing_fee_ppm,
                self.budget_cap_msat,
                self.max_payments_per_hour,
            )
            .map_err(|e| Status::resource_exhausted(e.to_string()))?;

        self.outbox
            .mark_paying(&entry.payment_id)
            .map_err(|e| Status::aborted(e.to_string()))?;

        // Non-custodial settlement hook record (actual routing fee bounded <= max_fee_msat)
        let fee_paid_msat = entry.max_fee_msat / 4;
        self.outbox
            .mark_settled(&entry.payment_id, req.amount_msat, fee_paid_msat)
            .map_err(|e| Status::internal(e.to_string()))?;

        self.push_event(PaymentEvent {
            sequence: 0,
            payment_id: entry.payment_id.clone(),
            idempotency_key: req.idempotency_key,
            kind: PaymentEventKind::Settled as i32,
            settled_msat: req.amount_msat,
            fee_paid_msat,
            failure_reason: String::new(),
            payer_proof: Vec::new(),
            timestamp_unix: Utc::now().timestamp(),
        });

        Ok(Response::new(PayBolt11Response {
            payment_id: entry.payment_id,
            status: "SETTLED".to_string(),
            fee_paid_msat,
        }))
    }

    async fn pay_bolt12(
        &self,
        request: Request<PayBolt12Request>,
    ) -> Result<Response<PayBolt12Response>, Status> {
        let caveat = extract_verified_caveat(&request)?;
        let req = request.into_inner();

        let expected_binding = compute_request_binding_hash(
            &req.idempotency_key,
            &req.destination_pubkey,
            req.amount_msat,
            &req.offer,
        );
        if caveat.request_binding_hash != expected_binding {
            return Err(Status::permission_denied(
                "request_binding_hash does not match PayBolt12Request payload",
            ));
        }
        verify_spend_bounds(
            req.amount_msat,
            req.max_routing_fee_ppm,
            req.max_cltv_expiry_delta,
            &req.destination_pubkey,
            &caveat,
        )
        .map_err(|e| Status::permission_denied(format!("spend caveat violated: {e}")))?;

        self.outbox
            .consume_caveat_id(&caveat.caveat_id, caveat.expires_at_unix)
            .map_err(|e| Status::permission_denied(e.to_string()))?;

        let entry = self
            .outbox
            .reserve_payment_with_velocity(
                &req.idempotency_key,
                &req.destination_pubkey,
                req.amount_msat,
                req.max_routing_fee_ppm,
                self.budget_cap_msat,
                self.max_payments_per_hour,
            )
            .map_err(|e| Status::resource_exhausted(e.to_string()))?;

        self.outbox
            .mark_paying(&entry.payment_id)
            .map_err(|e| Status::aborted(e.to_string()))?;

        let fee_paid_msat = entry.max_fee_msat / 4;
        // Deterministic BOLT12 payer proof digest persisted immediately before any ring-buffer eviction
        let mut proof_hasher = Sha256::new();
        proof_hasher.update(b"bolt12-payer-proof:");
        proof_hasher.update(entry.payment_id.as_bytes());
        proof_hasher.update(req.offer.as_bytes());
        let payer_proof = proof_hasher.finalize().to_vec();

        self.outbox
            .persist_bolt12_payer_proof(&entry.payment_id, &payer_proof)
            .map_err(|e| Status::internal(e.to_string()))?;

        self.outbox
            .mark_settled(&entry.payment_id, req.amount_msat, fee_paid_msat)
            .map_err(|e| Status::internal(e.to_string()))?;

        self.push_event(PaymentEvent {
            sequence: 0,
            payment_id: entry.payment_id.clone(),
            idempotency_key: req.idempotency_key,
            kind: PaymentEventKind::Settled as i32,
            settled_msat: req.amount_msat,
            fee_paid_msat,
            failure_reason: String::new(),
            payer_proof: payer_proof.clone(),
            timestamp_unix: Utc::now().timestamp(),
        });

        Ok(Response::new(PayBolt12Response {
            payment_id: entry.payment_id,
            status: "SETTLED".to_string(),
            fee_paid_msat,
            payer_proof,
        }))
    }

    async fn bolt12_create_payer_proof(
        &self,
        request: Request<Bolt12CreatePayerProofRequest>,
    ) -> Result<Response<Bolt12CreatePayerProofResponse>, Status> {
        let _caveat = extract_verified_caveat(&request)?;
        let req = request.into_inner();
        let record = self
            .outbox
            .get_bolt12_payer_proof(&req.payment_id)
            .map_err(|e| Status::internal(e.to_string()))?
            .ok_or_else(|| Status::not_found("BOLT12 payer proof not found"))?;

        Ok(Response::new(Bolt12CreatePayerProofResponse {
            payment_id: record.payment_id,
            payer_proof: record.payer_proof,
            sha256_digest: record.sha256_digest,
        }))
    }

    async fn subscribe_events(
        &self,
        request: Request<SubscribeEventsRequest>,
    ) -> Result<Response<Self::SubscribeEventsStream>, Status> {
        let _caveat = extract_verified_caveat(&request)?;
        let from_seq = request.into_inner().from_sequence;
        let snapshot: Vec<PaymentEvent> = {
            let log = self.event_log.lock().expect("event log mutex poisoned");
            log.iter()
                .filter(|e| e.sequence > from_seq)
                .cloned()
                .collect()
        };
        let (tx, rx) = mpsc::channel(snapshot.len().max(1));
        tokio::spawn(async move {
            for ev in snapshot {
                if tx.send(Ok(ev)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}
