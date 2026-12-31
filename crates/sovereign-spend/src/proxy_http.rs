use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tracing::{info, warn};
use uuid::Uuid;

use crate::audit_proof::{compute_merkle_root, generate_inclusion_proof};
use crate::crypto_policy::constant_time_str_eq;
use crate::egress_dlp::{scan_and_redact_json, EgressDlpMode};
use crate::ledger::{
    canonical_json_string, PolicyViolation, ReservationId, SpendLedger, GENESIS_HASH,
};
use crate::metrics::{emit_security_webhook, TelemetryMetrics};
use crate::policy::{ExecutionBoundaryPolicy, LoopAction};
use crate::resilience::{AgentRateLimiter, UpstreamCircuitBreaker};
use crate::sanitizer::sanitize_json_value;

#[derive(Debug, Default)]
pub struct LoopBreakerState {
    recent_calls: HashMap<(String, String), VecDeque<Instant>>,
    task_tokens: HashMap<String, u64>,
}

impl LoopBreakerState {
    pub fn check_and_record_call(
        &mut self,
        agent_id: &str,
        call_hash: &str,
        task_id: Option<&str>,
        max_identical_per_min: u32,
        max_tokens_per_task: u64,
    ) -> Option<String> {
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);

        let key = (agent_id.to_string(), call_hash.to_string());
        let window = self.recent_calls.entry(key).or_default();
        while let Some(&front) = window.front() {
            if front < cutoff {
                window.pop_front();
            } else {
                break;
            }
        }
        window.push_back(now);

        if window.len() as u32 > max_identical_per_min {
            return Some(format!(
                "identical call count {} exceeded max_identical_calls_per_min={}",
                window.len(),
                max_identical_per_min
            ));
        }

        if let Some(tid) = task_id {
            let consumed = self.task_tokens.get(tid).copied().unwrap_or(0);
            if consumed >= max_tokens_per_task {
                return Some(format!(
                    "task '{tid}' token usage {consumed} reached max_tokens_per_task={max_tokens_per_task}"
                ));
            }
        }

        None
    }

    pub fn record_task_tokens(&mut self, task_id: Option<&str>, total_tokens: u64) {
        if let Some(tid) = task_id {
            *self.task_tokens.entry(tid.to_string()).or_insert(0) += total_tokens;
        }
    }
}

#[derive(Clone)]
pub struct ProxyState {
    pub policy: Arc<RwLock<Arc<ExecutionBoundaryPolicy>>>,
    pub policy_path: Option<PathBuf>,
    pub policy_pubkey_b64: Option<String>,
    pub admin_token: Option<String>,
    pub ledger: SpendLedger,
    pub client: reqwest::Client,
    pub loop_breaker: Arc<Mutex<LoopBreakerState>>,
    pub rate_limiter: Arc<Mutex<AgentRateLimiter>>,
    pub circuit_breaker: Arc<Mutex<UpstreamCircuitBreaker>>,
    pub metrics: Arc<TelemetryMetrics>,
}

impl ProxyState {
    pub fn new(policy: ExecutionBoundaryPolicy, ledger: SpendLedger) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .build()
            .expect("failed to build reqwest client");
        Self {
            policy: Arc::new(RwLock::new(Arc::new(policy))),
            policy_path: None,
            policy_pubkey_b64: None,
            admin_token: None,
            ledger,
            client,
            loop_breaker: Arc::new(Mutex::new(LoopBreakerState::default())),
            rate_limiter: Arc::new(Mutex::new(AgentRateLimiter::default())),
            circuit_breaker: Arc::new(Mutex::new(UpstreamCircuitBreaker::default())),
            metrics: TelemetryMetrics::new(),
        }
    }

    pub fn with_admin_token(mut self, token: impl Into<String>) -> Self {
        self.admin_token = Some(token.into());
        self
    }

    pub fn with_reload_source(
        mut self,
        policy_path: PathBuf,
        policy_pubkey_b64: Option<String>,
    ) -> Self {
        self.policy_path = Some(policy_path);
        self.policy_pubkey_b64 = policy_pubkey_b64;
        self
    }

    pub fn current_policy(&self) -> Arc<ExecutionBoundaryPolicy> {
        self.policy.read().expect("policy rwlock poisoned").clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderKind {
    OpenAi,
    Anthropic,
}

fn compute_normalized_call_hash(body: &Value) -> String {
    let normalized = json!({
        "model": body.get("model").cloned().unwrap_or(Value::Null),
        "messages": body.get("messages").cloned().unwrap_or(Value::Null),
        "system": body.get("system").cloned().unwrap_or(Value::Null),
        "tools": body.get("tools").cloned().unwrap_or(Value::Null),
    });
    let canonical = canonical_json_string(&normalized);
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

fn estimate_reservation_micro_usd(
    headers: &HeaderMap,
    body: &Value,
    policy: &ExecutionBoundaryPolicy,
    model: &str,
) -> u64 {
    // A client's estimate may increase the reservation, never reduce it.
    let floor = headers
        .get("x-max-cost-usd")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<f64>().ok())
        .map(ExecutionBoundaryPolicy::usd_to_micro_usd)
        .unwrap_or(0);
    let max_out_tokens = body
        .get("max_completion_tokens")
        .or_else(|| body.get("max_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(1024);
    let body_bytes = serde_json::to_string(body)
        .map(|s| s.len() as u64)
        .unwrap_or(256);
    let est_prompt_tokens = (body_bytes / 4).max(16);
    policy
        .compute_token_cost_micro_usd(model, est_prompt_tokens, max_out_tokens)
        .max(floor)
        .max(1)
}

fn extract_usage(provider: ProviderKind, payload: &Value) -> (u64, u64) {
    match provider {
        ProviderKind::OpenAi => {
            let usage = payload.get("usage");
            let prompt = usage
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let completion = usage
                .and_then(|u| u.get("completion_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            (prompt, completion)
        }
        ProviderKind::Anthropic => {
            let usage = payload.get("usage");
            let input = usage
                .and_then(|u| u.get("input_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let output = usage
                .and_then(|u| u.get("output_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            (input, output)
        }
    }
}

fn parse_sse_usage_line(
    provider: ProviderKind,
    line: &str,
    prompt_acc: &mut u64,
    completion_acc: &mut u64,
) {
    let trimmed = line.trim();
    let Some(data) = trimmed.strip_prefix("data:") else {
        return;
    };
    let data = data.trim();
    if data.is_empty() || data == "[DONE]" {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(data) else {
        return;
    };

    match provider {
        ProviderKind::OpenAi => {
            if let Some(usage) = val.get("usage") {
                if let Some(p) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                    *prompt_acc = p;
                }
                if let Some(c) = usage.get("completion_tokens").and_then(Value::as_u64) {
                    *completion_acc = c;
                }
            }
        }
        ProviderKind::Anthropic => {
            if let Some(msg_usage) = val.get("message").and_then(|m| m.get("usage")) {
                if let Some(i) = msg_usage.get("input_tokens").and_then(Value::as_u64) {
                    *prompt_acc = i;
                }
            }
            if let Some(usage) = val.get("usage") {
                if let Some(i) = usage.get("input_tokens").and_then(Value::as_u64) {
                    *prompt_acc = i;
                }
                if let Some(o) = usage.get("output_tokens").and_then(Value::as_u64) {
                    *completion_acc = o;
                }
            }
        }
    }
}

async fn handle_openai_chat(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    proxy_llm_request(
        state,
        headers,
        body,
        ProviderKind::OpenAi,
        "/v1/chat/completions",
    )
    .await
}

async fn handle_anthropic_messages(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    proxy_llm_request(
        state,
        headers,
        body,
        ProviderKind::Anthropic,
        "/v1/messages",
    )
    .await
}

async fn proxy_llm_request(
    state: ProxyState,
    headers: HeaderMap,
    mut body: Value,
    provider: ProviderKind,
    path: &str,
) -> Response {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let policy = state.current_policy();

    let agent_id = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("default-agent")
        .to_string();
    let idempotency_key = headers
        .get("x-idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let task_id = headers
        .get("x-task-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    // 0a. Persistent emergency kill-switch (global + per-agent)
    if let Ok(Some(reason)) = state.ledger.is_global_frozen() {
        state
            .metrics
            .blocked_emergency_freeze_total
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": {
                    "code": "EMERGENCY_FREEZE_ACTIVE",
                    "message": format!("Global emergency kill-switch is active: {reason}")
                }
            })),
        )
            .into_response();
    }
    if let Ok(Some(reason)) = state.ledger.is_agent_frozen(&agent_id) {
        state
            .metrics
            .blocked_emergency_freeze_total
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": {
                    "code": "AGENT_FROZEN",
                    "agent_id": agent_id,
                    "message": format!("Agent is frozen by operator kill-switch: {reason}")
                }
            })),
        )
            .into_response();
    }

    // 0b. Sliding-window per-agent RPM rate limiter
    {
        let max_rpm = policy.effective_max_rpm(&agent_id);
        let mut rl = state
            .rate_limiter
            .lock()
            .expect("rate limiter mutex poisoned");
        if let Err(retry_after) = rl.check_and_record(&agent_id, max_rpm) {
            state
                .metrics
                .blocked_rate_limit_total
                .fetch_add(1, Ordering::Relaxed);
            return Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("content-type", "application/json")
                .header("retry-after", retry_after.to_string())
                .body(Body::from(
                    json!({
                        "error": {
                            "code": "RATE_LIMITED",
                            "agent_id": agent_id,
                            "max_requests_per_min": max_rpm,
                            "retry_after_secs": retry_after
                        }
                    })
                    .to_string(),
                ))
                .unwrap_or_else(|_| StatusCode::TOO_MANY_REQUESTS.into_response());
        }
    }

    // 0c. Outbound Egress DLP (detects/redacts/blocks leaked API keys, PEMs, xprv, nsec)
    let mut dlp_redacted = false;
    if policy.egress_dlp_mode != EgressDlpMode::Off {
        let dlp_findings = scan_and_redact_json(&mut body);
        if !dlp_findings.is_empty() {
            let secret_types: Vec<&str> = dlp_findings.iter().map(|f| f.secret_type).collect();
            emit_security_webhook(
                state.client.clone(),
                policy.alert_webhook_url.clone(),
                "EGRESS_DLP_SECRET_DETECTED",
                "HIGH",
                json!({
                    "agent_id": agent_id,
                    "mode": policy.egress_dlp_mode,
                    "secret_types": secret_types
                }),
            );
            match policy.egress_dlp_mode {
                EgressDlpMode::Block => {
                    state
                        .metrics
                        .egress_dlp_blocks_total
                        .fetch_add(1, Ordering::Relaxed);
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "error": {
                                "code": "EGRESS_DLP_BLOCKED",
                                "message": "Outbound secret/private key detected and blocked by Egress DLP",
                                "secret_types": secret_types
                            }
                        })),
                    )
                        .into_response();
                }
                EgressDlpMode::Redact => {
                    dlp_redacted = true;
                    state
                        .metrics
                        .egress_dlp_redactions_total
                        .fetch_add(dlp_findings.len() as u64, Ordering::Relaxed);
                    warn!(agent_id = %agent_id, secrets = ?secret_types, "Egress DLP redacted outbound secret(s) before upstream dispatch");
                }
                EgressDlpMode::Off => {}
            }
        }
    }

    if policy.mcp_pinning.strip_untrusted_memos {
        let findings = sanitize_json_value(&mut body);
        if !findings.is_empty() {
            state
                .metrics
                .sanitized_payloads_total
                .fetch_add(1, Ordering::Relaxed);
            warn!(agent_id = %agent_id, count = findings.len(), "sanitized untrusted payload in HTTP proxy request");
            emit_security_webhook(
                state.client.clone(),
                policy.alert_webhook_url.clone(),
                "PROMPT_INJECTION_SANITIZED",
                "WARN",
                json!({ "agent_id": agent_id, "findings_count": findings.len() }),
            );
        }
    }

    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();

    // Per-agent model allowlist enforcement
    if !policy.is_model_allowed_for_agent(&agent_id, &model) {
        state
            .metrics
            .blocked_agent_model_total
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "code": "AGENT_MODEL_NOT_ALLOWED",
                    "agent_id": agent_id,
                    "model": model
                }
            })),
        )
            .into_response();
    }

    let is_streaming = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let call_hash = compute_normalized_call_hash(&body);

    // 1. Loop-breaker check
    let loop_trip = {
        let mut lb = state
            .loop_breaker
            .lock()
            .expect("loop breaker mutex poisoned");
        lb.check_and_record_call(
            &agent_id,
            &call_hash,
            task_id.as_deref(),
            policy.loop_breaker.max_identical_calls_per_min,
            policy.loop_breaker.max_tokens_per_task,
        )
    };

    let mut routed_to_local_mesh = false;
    let base_url = if let Some(reason) = loop_trip {
        match policy.loop_breaker.action_on_trip {
            LoopAction::Block => {
                state
                    .metrics
                    .blocked_loop_total
                    .fetch_add(1, Ordering::Relaxed);
                emit_security_webhook(
                    state.client.clone(),
                    policy.alert_webhook_url.clone(),
                    "LOOP_BREAKER_BLOCKED",
                    "WARN",
                    json!({ "agent_id": agent_id, "reason": reason }),
                );
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": {
                            "code": "LOOP_BREAKER_TRIPPED",
                            "message": reason,
                            "action": "block"
                        }
                    })),
                )
                    .into_response();
            }
            LoopAction::FallbackLocalMesh => {
                state
                    .metrics
                    .mesh_failovers_total
                    .fetch_add(1, Ordering::Relaxed);
                warn!(agent_id = %agent_id, reason = %reason, "loop breaker tripped; failing over to local Mesh LLM");
                routed_to_local_mesh = true;
                policy.upstreams.local_mesh_base_url.clone()
            }
        }
    } else {
        match provider {
            ProviderKind::OpenAi => policy.upstreams.openai_base_url.clone(),
            ProviderKind::Anthropic => policy.upstreams.anthropic_base_url.clone(),
        }
    };

    // 1b. Upstream circuit breaker check (auto-failover to local Mesh when Open)
    let base_url = if !routed_to_local_mesh {
        let circuit_open = {
            let mut cb = state
                .circuit_breaker
                .lock()
                .expect("circuit breaker mutex poisoned");
            cb.is_open(&base_url)
        };
        if circuit_open {
            if policy.loop_breaker.action_on_trip == LoopAction::FallbackLocalMesh {
                state
                    .metrics
                    .mesh_failovers_total
                    .fetch_add(1, Ordering::Relaxed);
                warn!(upstream = %base_url, "upstream circuit breaker open; failing over to local Mesh LLM");
                routed_to_local_mesh = true;
                policy.upstreams.local_mesh_base_url.clone()
            } else {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": {
                            "code": "UPSTREAM_CIRCUIT_OPEN",
                            "upstream": base_url
                        }
                    })),
                )
                    .into_response();
            }
        } else {
            base_url
        }
    } else {
        base_url
    };

    let target_url = format!("{}{}", base_url.trim_end_matches('/'), path);
    if !policy.is_upstream_allowed(&target_url) {
        state
            .metrics
            .blocked_upstream_total
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "code": "UPSTREAM_NOT_ALLOWED",
                    "message": format!("upstream '{target_url}' is not in allowed_upstreams")
                }
            })),
        )
            .into_response();
    }

    // 2. Atomic SQLite WAL budget reservation (BEGIN IMMEDIATE) with per-agent quota isolation
    let reserve_micro_usd = if routed_to_local_mesh {
        0
    } else {
        estimate_reservation_micro_usd(&headers, &body, &policy, &model)
    };

    let reservation_id: ReservationId = match state.ledger.reserve_budget_with_agent_cap(
        &idempotency_key,
        &agent_id,
        reserve_micro_usd,
        policy.effective_max_call_micro_usd(&agent_id),
        policy.daily_cap_micro_usd(),
        policy.monthly_cap_micro_usd(),
        policy.agent_daily_cap_micro_usd(&agent_id),
    ) {
        Ok(id) => id,
        Err(PolicyViolation::DuplicateRequest) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({"error":{"code":"DUPLICATE_REQUEST"}})),
            )
                .into_response();
        }
        Err(PolicyViolation::BudgetExceeded {
            window,
            current_micro_usd,
            requested_micro_usd,
            cap_micro_usd,
        }) => {
            state
                .metrics
                .blocked_budget_total
                .fetch_add(1, Ordering::Relaxed);
            emit_security_webhook(
                state.client.clone(),
                policy.alert_webhook_url.clone(),
                "BUDGET_EXCEEDED",
                "CRITICAL",
                json!({
                    "agent_id": agent_id,
                    "window": window,
                    "current_micro_usd": current_micro_usd,
                    "requested_micro_usd": requested_micro_usd,
                    "cap_micro_usd": cap_micro_usd
                }),
            );
            return (
                StatusCode::PAYMENT_REQUIRED,
                Json(json!({
                    "error": {
                        "code": "BUDGET_EXCEEDED",
                        "window": window,
                        "current_micro_usd": current_micro_usd,
                        "requested_micro_usd": requested_micro_usd,
                        "cap_micro_usd": cap_micro_usd
                    }
                })),
            )
                .into_response();
        }
        Err(PolicyViolation::PerCallCapExceeded {
            requested_micro_usd,
            max_call_micro_usd,
        }) => {
            state
                .metrics
                .blocked_per_call_total
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::PAYMENT_REQUIRED,
                Json(json!({
                    "error": {
                        "code": "PER_CALL_CAP_EXCEEDED",
                        "requested_micro_usd": requested_micro_usd,
                        "max_call_micro_usd": max_call_micro_usd
                    }
                })),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": { "code": "LEDGER_ERROR", "message": err.to_string() } })),
            )
                .into_response();
        }
    };

    // 3. Forward request upstream (never storing API keys)
    let mut req_builder = state.client.post(&target_url).json(&body);
    for hdr_name in [
        "authorization",
        "x-api-key",
        "anthropic-version",
        "openai-organization",
    ] {
        if routed_to_local_mesh && hdr_name != "anthropic-version" {
            continue;
        }
        if let Some(val) = headers.get(hdr_name) {
            req_builder = req_builder.header(hdr_name, val.clone());
        }
    }

    let upstream_res = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            if !routed_to_local_mesh {
                let tripped = {
                    let mut cb = state
                        .circuit_breaker
                        .lock()
                        .expect("circuit breaker mutex poisoned");
                    cb.record_failure(&base_url)
                };
                if tripped {
                    state
                        .metrics
                        .circuit_breaker_trips_total
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            let _ = state
                .ledger
                .release_reservation(&reservation_id, &format!("upstream_transport_error: {err}"));
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": {
                        "code": "UPSTREAM_UNREACHABLE",
                        "message": err.to_string()
                    }
                })),
            )
                .into_response();
        }
    };

    let status =
        StatusCode::from_u16(upstream_res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream_res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();

    if !status.is_success() {
        if status.is_server_error() && !routed_to_local_mesh {
            let tripped = {
                let mut cb = state
                    .circuit_breaker
                    .lock()
                    .expect("circuit breaker mutex poisoned");
                cb.record_failure(&base_url)
            };
            if tripped {
                state
                    .metrics
                    .circuit_breaker_trips_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        let _ = state.ledger.release_reservation(
            &reservation_id,
            &format!("upstream_http_{}", status.as_u16()),
        );
        let err_bytes = upstream_res.bytes().await.unwrap_or_default();
        return Response::builder()
            .status(status)
            .header("content-type", content_type)
            .body(Body::from(err_bytes))
            .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
    }

    if !routed_to_local_mesh {
        let mut cb = state
            .circuit_breaker
            .lock()
            .expect("circuit breaker mutex poisoned");
        cb.record_success(&base_url);
    }

    let effective_model = if routed_to_local_mesh {
        "mesh-local".to_string()
    } else {
        model.clone()
    };

    // 4a. Streaming SSE response path
    if is_streaming || content_type.contains("text/event-stream") {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
        let ledger_clone = state.ledger.clone();
        let policy_clone = policy.clone();
        let lb_clone = state.loop_breaker.clone();
        let metrics_clone = state.metrics.clone();
        let res_id_clone = reservation_id.clone();
        let target_clone = target_url.clone();
        let task_id_clone = task_id.clone();

        tokio::spawn(async move {
            let mut stream = upstream_res.bytes_stream();
            let mut line_buf = String::new();
            let mut prompt_tokens = 0u64;
            let mut completion_tokens = 0u64;

            while let Some(chunk_res) = stream.next().await {
                match chunk_res {
                    Ok(bytes) => {
                        if let Ok(chunk_str) = std::str::from_utf8(&bytes) {
                            line_buf.push_str(chunk_str);
                            while let Some(nl_idx) = line_buf.find('\n') {
                                let line = line_buf[..nl_idx].to_string();
                                line_buf.drain(..=nl_idx);
                                parse_sse_usage_line(
                                    provider,
                                    &line,
                                    &mut prompt_tokens,
                                    &mut completion_tokens,
                                );
                            }
                        }
                        if tx.send(Ok(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(std::io::Error::other(err.to_string()))).await;
                        break;
                    }
                }
            }
            if !line_buf.is_empty() {
                parse_sse_usage_line(
                    provider,
                    &line_buf,
                    &mut prompt_tokens,
                    &mut completion_tokens,
                );
            }

            let actual_micro_usd = if routed_to_local_mesh {
                0
            } else if prompt_tokens == 0 && completion_tokens == 0 {
                reserve_micro_usd
            } else {
                policy_clone.compute_token_cost_micro_usd(
                    &effective_model,
                    prompt_tokens,
                    completion_tokens,
                )
            };

            {
                let mut lb = lb_clone.lock().expect("loop breaker mutex poisoned");
                lb.record_task_tokens(task_id_clone.as_deref(), prompt_tokens + completion_tokens);
            }

            if let Ok(rec) = ledger_clone.commit_settlement(
                &res_id_clone,
                actual_micro_usd,
                policy_clone.human_approval_threshold_micro_usd(),
                json!({
                    "upstream": target_clone,
                    "model": effective_model,
                    "streaming": true,
                    "routed_to_local_mesh": routed_to_local_mesh,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens
                }),
            ) {
                metrics_clone
                    .requests_settled_total
                    .fetch_add(1, Ordering::Relaxed);
                if rec.human_approval_required {
                    metrics_clone
                        .approvals_enqueued_total
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        let body_stream = ReceiverStream::new(rx);
        let mut resp = Response::builder()
            .status(status)
            .header("content-type", "text/event-stream")
            .header("x-sovereign-spend-reservation", reservation_id.0)
            .body(Body::from_stream(body_stream))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        if routed_to_local_mesh {
            resp.headers_mut().insert(
                "x-sovereign-spend-routed",
                HeaderValue::from_static("fallback_local_mesh"),
            );
        }
        if dlp_redacted {
            resp.headers_mut().insert(
                "x-sovereign-spend-dlp-redacted",
                HeaderValue::from_static("true"),
            );
        }
        return resp;
    }

    // 4b. Non-streaming JSON response path
    let resp_bytes = match upstream_res.bytes().await {
        Ok(b) => b,
        Err(err) => {
            let _ = state
                .ledger
                .release_reservation(&reservation_id, &format!("read_body_error: {err}"));
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": { "code": "UPSTREAM_READ_ERROR", "message": err.to_string() } })),
            )
                .into_response();
        }
    };

    let (prompt_tokens, completion_tokens) = serde_json::from_slice::<Value>(&resp_bytes)
        .map(|val| extract_usage(provider, &val))
        .unwrap_or((0, 0));

    let actual_micro_usd = if routed_to_local_mesh {
        0
    } else if prompt_tokens == 0 && completion_tokens == 0 {
        reserve_micro_usd
    } else {
        policy.compute_token_cost_micro_usd(&effective_model, prompt_tokens, completion_tokens)
    };

    {
        let mut lb = state
            .loop_breaker
            .lock()
            .expect("loop breaker mutex poisoned");
        lb.record_task_tokens(task_id.as_deref(), prompt_tokens + completion_tokens);
    }

    let receipt = state.ledger.commit_settlement(
        &reservation_id,
        actual_micro_usd,
        policy.human_approval_threshold_micro_usd(),
        json!({
            "upstream": target_url,
            "model": effective_model,
            "streaming": false,
            "routed_to_local_mesh": routed_to_local_mesh,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens
        }),
    );

    let mut builder = Response::builder()
        .status(status)
        .header("content-type", content_type);
    if routed_to_local_mesh {
        builder = builder.header("x-sovereign-spend-routed", "fallback_local_mesh");
    }
    if dlp_redacted {
        builder = builder.header("x-sovereign-spend-dlp-redacted", "true");
    }
    if let Ok(rec) = receipt {
        state
            .metrics
            .requests_settled_total
            .fetch_add(1, Ordering::Relaxed);
        if rec.human_approval_required {
            state
                .metrics
                .approvals_enqueued_total
                .fetch_add(1, Ordering::Relaxed);
        }
        builder = builder
            .header("x-sovereign-spend-receipt", rec.entry_hash)
            .header("x-sovereign-spend-status", rec.status);
    }
    builder
        .body(Body::from(resp_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn check_admin_auth(state: &ProxyState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(expected) = state
        .admin_token
        .as_deref()
        .filter(|v| !v.trim().is_empty())
    else {
        return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
    };
    let provided = headers
        .get("x-sovereign-admin-token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
        });
    match provided {
        Some(tok) if constant_time_str_eq(tok, expected) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": {
                    "code": "ADMIN_UNAUTHORIZED",
                    "message": "missing or invalid admin bearer token"
                }
            })),
        )
            .into_response()),
    }
}

async fn health_handler(State(state): State<ProxyState>) -> impl IntoResponse {
    let global_freeze = state.ledger.is_global_frozen().ok().flatten();
    Json(json!({
        "status": if global_freeze.is_some() { "frozen" } else { "ok" },
        "service": "sovereign-spend"

    }))
}

#[derive(Debug, Deserialize, Serialize)]
pub struct EnqueueApprovalRequest {
    pub reservation_id: Option<String>,
    pub agent_id: String,
    pub kind: String,
    pub amount_micro_usd: u64,
    pub payload: Value,
}

#[derive(Debug, Deserialize)]
struct EntriesQuery {
    limit: Option<usize>,
}

async fn list_approvals_handler(State(state): State<ProxyState>) -> impl IntoResponse {
    match state.ledger.list_approvals(true) {
        Ok(items) => (StatusCode::OK, Json(json!({ "approvals": items }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn enqueue_approval_handler(
    State(state): State<ProxyState>,
    Json(req): Json<EnqueueApprovalRequest>,
) -> impl IntoResponse {
    // Only the runtime may attach a review to an existing reservation.
    if req.reservation_id.is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match state.ledger.enqueue_approval(
        req.reservation_id.as_deref(),
        &req.agent_id,
        &req.kind,
        req.amount_micro_usd,
        &req.payload,
    ) {
        Ok(item) => {
            state
                .metrics
                .approvals_enqueued_total
                .fetch_add(1, Ordering::Relaxed);
            (StatusCode::CREATED, Json(item)).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn approve_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(unauth) = check_admin_auth(&state, &headers) {
        return unauth;
    }
    match state.ledger.decide_approval(&id, true) {
        Ok(Some(item)) => (StatusCode::OK, Json(item)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "approval not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn deny_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(unauth) = check_admin_auth(&state, &headers) {
        return unauth;
    }
    match state.ledger.decide_approval(&id, false) {
        Ok(Some(item)) => (StatusCode::OK, Json(item)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "approval not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn ledger_summary_handler(State(state): State<ProxyState>) -> impl IntoResponse {
    match state.ledger.summary() {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn ledger_entries_handler(
    State(state): State<ProxyState>,
    Query(q): Query<EntriesQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(50).min(500);
    match state.ledger.list_recent_entries(limit) {
        Ok(entries) => (StatusCode::OK, Json(json!({ "entries": entries }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn prometheus_metrics_handler(State(state): State<ProxyState>) -> impl IntoResponse {
    match state.ledger.summary() {
        Ok(summary) => {
            let frozen = state.ledger.is_global_frozen().ok().flatten().is_some();
            let body = state.metrics.render_prometheus(&summary, frozen);
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                .body(Body::from(body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn reload_policy_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(unauth) = check_admin_auth(&state, &headers) {
        return unauth;
    }
    let Some(ref path) = state.policy_path else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "no policy_path configured for hot-reload" })),
        )
            .into_response();
    };
    let reloaded = match state.policy_pubkey_b64.as_deref() {
        Some(pk) => ExecutionBoundaryPolicy::from_file_verified(path, pk),
        None => ExecutionBoundaryPolicy::from_file(path),
    };
    match reloaded {
        Ok(new_policy) => {
            let mut guard = state.policy.write().expect("policy rwlock poisoned");
            *guard = Arc::new(new_policy);
            info!(path = %path.display(), "hot-reloaded ExecutionBoundaryPolicy");
            (StatusCode::OK, Json(json!({ "status": "reloaded" }))).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("policy reload rejected: {e}") })),
        )
            .into_response(),
    }
}

pub fn build_proxy_router(state: ProxyState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/chat/completions", post(handle_openai_chat))
        .route("/v1/messages", post(handle_anthropic_messages))
        .with_state(state)
}

#[derive(Debug, Deserialize, Default)]
struct FreezeRequest {
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CheckpointQuery {
    leaf_index: Option<usize>,
}

async fn emergency_freeze_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    body: Option<Json<FreezeRequest>>,
) -> impl IntoResponse {
    if let Err(unauth) = check_admin_auth(&state, &headers) {
        return unauth;
    }
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "operator_triggered_emergency_freeze".to_string());
    match state.ledger.set_global_freeze(true, &reason) {
        Ok(()) => {
            let policy = state.current_policy();
            emit_security_webhook(
                state.client.clone(),
                policy.alert_webhook_url.clone(),
                "EMERGENCY_FREEZE_ENABLED",
                "CRITICAL",
                json!({ "reason": reason }),
            );
            (
                StatusCode::OK,
                Json(json!({ "emergency_frozen": true, "reason": reason })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn emergency_unfreeze_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(unauth) = check_admin_auth(&state, &headers) {
        return unauth;
    }
    match state.ledger.set_global_freeze(false, "cleared") {
        Ok(()) => (StatusCode::OK, Json(json!({ "emergency_frozen": false }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn emergency_agent_freeze_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    body: Option<Json<FreezeRequest>>,
) -> impl IntoResponse {
    if let Err(unauth) = check_admin_auth(&state, &headers) {
        return unauth;
    }
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "operator_frozen_agent".to_string());
    match state.ledger.set_agent_freeze(&agent_id, true, &reason) {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "agent_id": agent_id, "frozen": true, "reason": reason })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn emergency_agent_unfreeze_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> impl IntoResponse {
    if let Err(unauth) = check_admin_auth(&state, &headers) {
        return unauth;
    }
    match state.ledger.set_agent_freeze(&agent_id, false, "cleared") {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "agent_id": agent_id, "frozen": false })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn ledger_checkpoint_handler(
    State(state): State<ProxyState>,
    Query(q): Query<CheckpointQuery>,
) -> impl IntoResponse {
    match state.ledger.list_entries() {
        Ok(rows) => {
            let hashes: Vec<String> = rows.iter().map(|r| r.entry_hash.clone()).collect();
            let merkle_root = compute_merkle_root(&hashes);
            let head_hash = rows
                .last()
                .map(|r| r.entry_hash.clone())
                .unwrap_or_else(|| GENESIS_HASH.to_string());
            let max_seq = rows.last().map(|r| r.seq).unwrap_or(0);
            let inclusion_proof = q
                .leaf_index
                .and_then(|idx| generate_inclusion_proof(&hashes, idx).ok());
            (
                StatusCode::OK,
                Json(json!({
                    "entry_count": rows.len(),
                    "max_seq": max_seq,
                    "head_hash": head_hash,
                    "merkle_root": merkle_root,
                    "inclusion_proof": inclusion_proof
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn ledger_reap_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(unauth) = check_admin_auth(&state, &headers) {
        return unauth;
    }
    let ttl = state.current_policy().reservation_ttl_secs;
    match state.ledger.reap_stale_reservations(ttl) {
        Ok(reaped) => {
            state
                .metrics
                .stale_reservations_reaped_total
                .fetch_add(reaped, Ordering::Relaxed);
            (
                StatusCode::OK,
                Json(json!({ "reaped": reaped, "ttl_secs": ttl })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn require_admin(
    State(state): State<ProxyState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if let Err(response) = check_admin_auth(&state, request.headers()) {
        return response;
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    response
}

pub fn build_admin_router(state: ProxyState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/metrics", get(prometheus_metrics_handler))
        .route(
            "/approvals",
            get(list_approvals_handler).post(enqueue_approval_handler),
        )
        .route("/approvals/:id/approve", post(approve_handler))
        .route("/approvals/:id/deny", post(deny_handler))
        .route("/ledger/summary", get(ledger_summary_handler))
        .route("/ledger/entries", get(ledger_entries_handler))
        .route("/ledger/checkpoint", get(ledger_checkpoint_handler))
        .route("/ledger/reap", post(ledger_reap_handler))
        .route("/policy/reload", post(reload_policy_handler))
        .route("/emergency/freeze", post(emergency_freeze_handler))
        .route("/emergency/unfreeze", post(emergency_unfreeze_handler))
        .route(
            "/emergency/agents/:agent_id/freeze",
            post(emergency_agent_freeze_handler),
        )
        .route(
            "/emergency/agents/:agent_id/unfreeze",
            post(emergency_agent_unfreeze_handler),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_admin,
        ))
        .with_state(state)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received; draining connections and checkpointing SQLite WAL");
}

pub async fn run_proxy_servers_with_state(
    state: ProxyState,
    proxy_addr: SocketAddr,
    admin_addr: SocketAddr,
) -> anyhow::Result<()> {
    let proxy_app = build_proxy_router(state.clone());
    let admin_app = build_admin_router(state.clone());

    // Background stale-reservation reaper (prevents phantom budget exhaustion on crashed clients)
    let reaper_state = state.clone();
    let reaper_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let ttl = reaper_state.current_policy().reservation_ttl_secs;
            if let Ok(reaped) = reaper_state.ledger.reap_stale_reservations(ttl) {
                if reaped > 0 {
                    reaper_state
                        .metrics
                        .stale_reservations_reaped_total
                        .fetch_add(reaped, Ordering::Relaxed);
                    warn!(
                        reaped,
                        ttl_secs = ttl,
                        "reaped abandoned RESERVED budget holds"
                    );
                }
            }
        }
    });

    let proxy_listener = tokio::net::TcpListener::bind(proxy_addr).await?;
    let admin_listener = tokio::net::TcpListener::bind(admin_addr).await?;

    info!(%proxy_addr, "sovereign-spend HTTP proxy listening");
    info!(%admin_addr, "sovereign-spend admin/approval/metrics API listening");

    let (tx_stop, rx_stop_a) = tokio::sync::watch::channel(false);
    let rx_stop_b = tx_stop.subscribe();
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = tx_stop.send(true);
    });

    let mut rx_a = rx_stop_a;
    let mut rx_b = rx_stop_b;

    tokio::try_join!(
        async move {
            axum::serve(proxy_listener, proxy_app)
                .with_graceful_shutdown(async move {
                    let _ = rx_a.changed().await;
                })
                .await
                .map_err(anyhow::Error::from)
        },
        async move {
            axum::serve(admin_listener, admin_app)
                .with_graceful_shutdown(async move {
                    let _ = rx_b.changed().await;
                })
                .await
                .map_err(anyhow::Error::from)
        },
    )?;

    reaper_handle.abort();
    let _ = state.ledger.checkpoint_wal();
    info!("sovereign-spend shutdown complete");
    Ok(())
}

pub async fn run_proxy_servers(
    policy: ExecutionBoundaryPolicy,
    ledger: SpendLedger,
    proxy_addr: SocketAddr,
    admin_addr: SocketAddr,
) -> anyhow::Result<()> {
    let state = ProxyState::new(policy, ledger);
    run_proxy_servers_with_state(state, proxy_addr, admin_addr).await
}
