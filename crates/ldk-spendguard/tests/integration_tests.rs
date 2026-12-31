use chrono::Utc;
use tempfile::tempdir;
use tokio_stream::StreamExt;
use tonic::service::Interceptor;
use tonic::transport::Server;
use tonic::Request;

use ldk_spendguard::grpc_service::LdkSpendGuardGrpcServer;
use ldk_spendguard::macaroon_caveat::{
    compute_request_binding_hash, mint_macaroon_caveat, verify_macaroon_caveat,
    verify_spend_bounds, SpendGuardInterceptor, AMOUNT_MSAT_METADATA_KEY, CAVEAT_METADATA_KEY,
    CLTV_DELTA_METADATA_KEY, DEST_PUBKEY_METADATA_KEY, FEE_PPM_METADATA_KEY,
    REQUEST_BINDING_METADATA_KEY,
};
use ldk_spendguard::oi_policy::{
    PaymentIntent, PolicyDecision, SpendPolicyConfig, SpendingPolicyHook, SqliteWalPolicyHook,
};
use ldk_spendguard::proto::ldk_spend_guard_service_client::LdkSpendGuardServiceClient;
use ldk_spendguard::proto::{
    Bolt12CreatePayerProofRequest, PayBolt12Request, PaymentEvent, PaymentEventKind, SpendCaveat,
    SubscribeEventsRequest,
};
use ldk_spendguard::wal_outbox::{PaymentState, WalError, WalOutbox};

/// Proof 5: `ldk-spendguard` crash-recovery reconciliation resuming an interrupted `PAYING`
/// state without double-paying, plus immediate `Bolt12CreatePayerProof` persistence.
#[test]
fn test_5_ldk_crash_recovery_reconciliation_without_double_pay() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("ldk_outbox.db");

    let dest_pubkey = "02a1633cafcc01ebfb6d78e39f687a1f0995c62fc95f51ead10a02ee0be551b5dc";
    let payment_id: String;

    {
        let outbox = WalOutbox::open(&db_path).unwrap();
        let reserved = outbox
            .reserve_payment("inv-order-42", dest_pubkey, 100_000_000, 5_000, 500_000_000)
            .unwrap();
        assert_eq!(reserved.state, PaymentState::Reserved);
        assert_eq!(reserved.max_fee_msat, 500_000);

        let paying = outbox.mark_paying(&reserved.payment_id).unwrap();
        assert_eq!(paying.state, PaymentState::Paying);
        payment_id = paying.payment_id;
    }

    let recovered = WalOutbox::open(&db_path).unwrap();
    let dup_err = recovered
        .reserve_payment("inv-order-42", dest_pubkey, 100_000_000, 5_000, 500_000_000)
        .unwrap_err();
    assert!(matches!(
        dup_err,
        WalError::DuplicateInFlightOrSettled {
            state: PaymentState::Paying,
            ..
        }
    ));

    let in_flight = recovered.list_in_flight_paying().unwrap();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(in_flight[0].payment_id, payment_id);

    let payer_proof_bytes = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    let missed_events = vec![PaymentEvent {
        sequence: 1,
        payment_id: payment_id.clone(),
        idempotency_key: "inv-order-42".to_string(),
        kind: PaymentEventKind::Settled as i32,
        settled_msat: 100_000_000,
        fee_paid_msat: 120_000,
        failure_reason: String::new(),
        payer_proof: payer_proof_bytes.clone(),
        timestamp_unix: Utc::now().timestamp(),
    }];

    let report = recovered.reconcile_events(&missed_events).unwrap();
    assert_eq!(report.events_processed, 1);
    assert_eq!(report.settled_count, 1);
    assert_eq!(report.payer_proofs_persisted, 1);
    assert_eq!(recovered.total_active_spend_msat().unwrap(), 100_120_000);

    let proof = recovered
        .get_bolt12_payer_proof(&payment_id)
        .unwrap()
        .unwrap();
    assert_eq!(proof.payer_proof, payer_proof_bytes);

    // Replaying sequence #1 is safely skipped
    let replay_report = recovered.reconcile_events(&missed_events).unwrap();
    assert_eq!(replay_report.events_processed, 0);
    assert_eq!(replay_report.events_skipped_duplicate, 1);
}

/// Verifies `tonic` `SpendGuardInterceptor`, HMAC-SHA256 macaroon spend caveats, and `OI-Kit` hook.
#[tokio::test]
async fn test_macaroon_caveat_tonic_interceptor_and_oi_kit_policy_hook() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("hook_outbox.db");
    let outbox = WalOutbox::open(&db_path).unwrap();
    let root_key = b"super-secret-local-root-key-32b!";
    let allowed_node = "03864ef025fde8fb587d989186ce6a4a186895ee44a926bfc370e2c366597a3f8f";

    let hook = SqliteWalPolicyHook::new(
        outbox,
        SpendPolicyConfig {
            total_budget_cap_msat: 500_000_000,
            max_single_payment_msat: 200_000_000,
            max_routing_fee_ppm: 2_500,
            max_cltv_expiry_delta: 144,
            allowed_node_pubkeys: vec![allowed_node.to_string()],
            caveat_ttl_secs: 60,
        },
        root_key.as_slice(),
    );

    let bad_intent = PaymentIntent {
        idempotency_key: "oi-bad-node".to_string(),
        destination_pubkey: "02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            .to_string(),
        amount_msat: 50_000_000,
        max_routing_fee_ppm: 1_000,
        cltv_expiry_delta: 40,
        invoice_or_offer: "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcgq"
            .to_string(),
        memo: None,
    };
    assert!(matches!(
        hook.evaluate_payment(&bad_intent).await.unwrap(),
        PolicyDecision::Rejected { .. }
    ));

    let good_intent = PaymentIntent {
        idempotency_key: "oi-good-1".to_string(),
        destination_pubkey: allowed_node.to_string(),
        amount_msat: 50_000_000,
        max_routing_fee_ppm: 1_000,
        cltv_expiry_delta: 40,
        invoice_or_offer: "lnbc500u1p0testinvoice".to_string(),
        memo: Some("API compute".to_string()),
    };
    let (payment_id, token, reserved_msat) =
        match hook.evaluate_payment(&good_intent).await.unwrap() {
            PolicyDecision::Approved {
                payment_id,
                caveat_token,
                reserved_msat,
            } => (payment_id, caveat_token, reserved_msat),
            PolicyDecision::Rejected { reason } => {
                panic!("expected Approved, got Rejected: {reason}")
            }
        };
    assert_eq!(reserved_msat, 50_050_000);

    let binding = compute_request_binding_hash(
        &good_intent.idempotency_key,
        &good_intent.destination_pubkey,
        good_intent.amount_msat,
        &good_intent.invoice_or_offer,
    );
    let mut interceptor = SpendGuardInterceptor::new(root_key.as_slice());

    let mut req = Request::new(());
    req.metadata_mut()
        .insert(CAVEAT_METADATA_KEY, token.parse().unwrap());
    req.metadata_mut()
        .insert(REQUEST_BINDING_METADATA_KEY, binding.parse().unwrap());
    req.metadata_mut()
        .insert(AMOUNT_MSAT_METADATA_KEY, "50000000".parse().unwrap());
    req.metadata_mut()
        .insert(FEE_PPM_METADATA_KEY, "1000".parse().unwrap());
    req.metadata_mut()
        .insert(CLTV_DELTA_METADATA_KEY, "40".parse().unwrap());
    req.metadata_mut()
        .insert(DEST_PUBKEY_METADATA_KEY, allowed_node.parse().unwrap());

    let intercepted = interceptor.call(req).unwrap();
    assert!(intercepted.extensions().get::<SpendCaveat>().is_some());

    let verified =
        verify_macaroon_caveat(root_key, &token, Utc::now().timestamp(), Some(&binding)).unwrap();
    assert!(verify_spend_bounds(50_000_000, 1_000, 40, allowed_node, &verified).is_ok());

    hook.on_payment_dispatched(&payment_id).await.unwrap();
    hook.on_payment_settled(&payment_id, 50_000_000, 12_000)
        .await
        .unwrap();
}

/// Proof 7: Live end-to-end HTTP/2 `tonic` gRPC Server & Client verifying:
/// - `PayBolt12` behind `SpendGuardInterceptor`
/// - Single-use `caveat_id` replay rejection
/// - `Bolt12CreatePayerProof` durable retrieval
/// - `SubscribeEvents` gRPC server stream
/// - Hourly velocity smurfing cap (`VelocityExceeded`)
#[tokio::test]
async fn test_7_live_tonic_grpc_server_anti_replay_and_velocity_smurfing() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("grpc_outbox.db");
    let outbox = WalOutbox::open(&db_path).unwrap();
    let root_key = b"live-grpc-root-secret-key-32byte";
    let dest = "02b4632d08485ff1df2db55b9dafd23347d1c47a457072a1e87be26896549a8737";

    let svc = LdkSpendGuardGrpcServer::new(outbox.clone(), 1_000_000_000, Some(2))
        .into_intercepted_service(root_key.as_slice());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

    let server_handle = tokio::spawn(async move {
        Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let mut client = LdkSpendGuardServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let now = Utc::now().timestamp();
    let offer = "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcgq";
    let binding = compute_request_binding_hash("grpc-key-1", dest, 10_000_000, offer);
    let caveat = SpendCaveat {
        caveat_id: "single-use-caveat-1".to_string(),
        request_binding_hash: binding,
        reserved_budget_msat: 10_050_000,
        max_routing_fee_ppm: 5_000,
        max_cltv_expiry_delta: 144,
        allowed_node_pubkeys: vec![dest.to_string()],
        issued_at_unix: now,
        expires_at_unix: now + 60,
    };
    let token = mint_macaroon_caveat(root_key, &caveat).unwrap();

    // 1. Live PayBolt12 over HTTP/2 gRPC succeeds
    let mut rpc_req = Request::new(PayBolt12Request {
        idempotency_key: "grpc-key-1".to_string(),
        offer: offer.to_string(),
        amount_msat: 10_000_000,
        max_routing_fee_ppm: 5_000,
        max_cltv_expiry_delta: 40,
        destination_pubkey: dest.to_string(),
        payer_note: "compute".to_string(),
    });
    rpc_req
        .metadata_mut()
        .insert(CAVEAT_METADATA_KEY, token.parse().unwrap());
    let resp = client.pay_bolt12(rpc_req).await.unwrap().into_inner();
    assert_eq!(resp.status, "SETTLED");
    assert!(!resp.payer_proof.is_empty());

    // 2. Replaying the exact same caveat token is rejected with PermissionDenied (single-use anti-replay!)
    let mut replay_req = Request::new(PayBolt12Request {
        idempotency_key: "grpc-key-1".to_string(),
        offer: offer.to_string(),
        amount_msat: 10_000_000,
        max_routing_fee_ppm: 5_000,
        max_cltv_expiry_delta: 40,
        destination_pubkey: dest.to_string(),
        payer_note: "compute".to_string(),
    });
    replay_req
        .metadata_mut()
        .insert(CAVEAT_METADATA_KEY, token.parse().unwrap());
    let replay_err = client.pay_bolt12(replay_req).await.unwrap_err();
    assert_eq!(replay_err.code(), tonic::Code::PermissionDenied);

    // 3. Retrieve durably persisted BOLT12 payer proof over gRPC
    let mut proof_req = Request::new(Bolt12CreatePayerProofRequest {
        payment_id: resp.payment_id.clone(),
    });
    proof_req
        .metadata_mut()
        .insert(CAVEAT_METADATA_KEY, token.parse().unwrap());
    let proof_resp = client
        .bolt12_create_payer_proof(proof_req)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(proof_resp.payer_proof, resp.payer_proof);
    assert_eq!(proof_resp.sha256_digest.len(), 64);

    // 4. Stream SubscribeEvents over gRPC
    let mut sub_req = Request::new(SubscribeEventsRequest { from_sequence: 0 });
    sub_req
        .metadata_mut()
        .insert(CAVEAT_METADATA_KEY, token.parse().unwrap());
    let mut stream = client.subscribe_events(sub_req).await.unwrap().into_inner();
    let ev = stream.next().await.unwrap().unwrap();
    assert_eq!(ev.sequence, 1);
    assert_eq!(ev.payment_id, resp.payment_id);

    // 5. Hourly velocity smurfing cap (max_payments_per_hour = 2): 2nd succeeds, 3rd rejected!
    outbox
        .reserve_payment_with_velocity("vel-2", dest, 1_000_000, 1_000, 1_000_000_000, Some(2))
        .unwrap();
    let vel_err = outbox
        .reserve_payment_with_velocity("vel-3", dest, 1_000_000, 1_000, 1_000_000_000, Some(2))
        .unwrap_err();
    assert!(matches!(vel_err, WalError::VelocityExceeded { .. }));

    server_handle.abort();
}

#[test]
fn test_8_hierarchical_macaroon_attenuation_privilege_escalation_and_network_guard() {
    use ldk_spendguard::{
        attenuate_macaroon_caveat, validate_invoice_network, verify_attenuated_macaroon_caveat,
        AttenuationRestriction, CaveatError, LightningNetwork,
    };

    let root_secret = b"treasury-root-hmac-secret-32bytes!";
    let now = chrono::Utc::now().timestamp();
    let node_a = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
    let node_b = "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    let node_evil =
        "02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string();
    let invoice = "lnbc50u1p0examplemainnetinvoice";
    let binding = compute_request_binding_hash("idem-att-1", &node_a, 25_000, invoice);

    // 1. Network guard enforces strict mainnet vs testnet/regtest binding
    validate_invoice_network(invoice, LightningNetwork::Mainnet).unwrap();
    assert!(matches!(
        validate_invoice_network(invoice, LightningNetwork::Testnet),
        Err(CaveatError::NetworkMismatch { .. })
    ));
    validate_invoice_network("lntb10u1ptestnet", LightningNetwork::Testnet).unwrap();
    validate_invoice_network("lnbcrt10u1pregtest", LightningNetwork::Regtest).unwrap();
    validate_invoice_network(
        "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcgq",
        LightningNetwork::Mainnet,
    )
    .unwrap();

    // 2. Mint root caveat (100_000 msat, 2000 ppm, allows [node_a, node_b], expires now+600)
    let root_caveat = SpendCaveat {
        caveat_id: "cav-root-001".to_string(),
        request_binding_hash: binding.clone(),
        reserved_budget_msat: 100_000,
        max_routing_fee_ppm: 2_000,
        max_cltv_expiry_delta: 144,
        allowed_node_pubkeys: vec![node_a.clone(), node_b.clone()],
        issued_at_unix: now - 10,
        expires_at_unix: now + 600,
    };
    let root_token = mint_macaroon_caveat(root_secret, &root_caveat).unwrap();

    // 3. Parent agent attenuates offline (NO root_secret!) for sub-agent: 40_000 msat, 1000 ppm, only node_a, expires now+120
    let sub_token = attenuate_macaroon_caveat(
        &root_token,
        AttenuationRestriction {
            max_budget_msat: Some(40_000),
            max_routing_fee_ppm: Some(1_000),
            max_cltv_expiry_delta: Some(72),
            allowed_node_pubkeys: Some(vec![node_a.clone()]),
            expires_at_unix: Some(now + 120),
        },
    )
    .unwrap();

    let verified =
        verify_attenuated_macaroon_caveat(root_secret, &sub_token, &binding, now).unwrap();
    assert_eq!(verified.reserved_budget_msat, 40_000);
    assert_eq!(verified.max_routing_fee_ppm, 1_000);
    assert_eq!(verified.max_cltv_expiry_delta, 72);
    assert_eq!(verified.allowed_node_pubkeys, vec![node_a.clone()]);

    // 4. Malicious child attempts privilege escalation (raising budget back to 90_000 or adding node_evil) -> REJECTED!
    let escalated_budget = attenuate_macaroon_caveat(
        &sub_token,
        AttenuationRestriction {
            max_budget_msat: Some(90_000),
            max_routing_fee_ppm: None,
            max_cltv_expiry_delta: None,
            allowed_node_pubkeys: None,
            expires_at_unix: None,
        },
    )
    .unwrap();
    assert!(matches!(
        verify_attenuated_macaroon_caveat(root_secret, &escalated_budget, &binding, now),
        Err(CaveatError::PrivilegeEscalation(_))
    ));

    let escalated_pubkey = attenuate_macaroon_caveat(
        &sub_token,
        AttenuationRestriction {
            max_budget_msat: None,
            max_routing_fee_ppm: None,
            max_cltv_expiry_delta: None,
            allowed_node_pubkeys: Some(vec![node_evil]),
            expires_at_unix: None,
        },
    )
    .unwrap();
    assert!(matches!(
        verify_attenuated_macaroon_caveat(root_secret, &escalated_pubkey, &binding, now),
        Err(CaveatError::PrivilegeEscalation(_))
    ));
}
