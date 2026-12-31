use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chrono::Utc;
use serde_json::{json, Value};
use tracing::warn;

use crate::ledger::SpendSummary;

/// Lock-free atomic telemetry counters exposed in Prometheus text exposition format at `GET /metrics`.
#[derive(Debug, Default)]
pub struct TelemetryMetrics {
    pub requests_total: AtomicU64,
    pub requests_settled_total: AtomicU64,
    pub blocked_budget_total: AtomicU64,
    pub blocked_per_call_total: AtomicU64,
    pub blocked_loop_total: AtomicU64,
    pub blocked_upstream_total: AtomicU64,
    pub blocked_agent_model_total: AtomicU64,
    pub blocked_emergency_freeze_total: AtomicU64,
    pub blocked_rate_limit_total: AtomicU64,
    pub egress_dlp_redactions_total: AtomicU64,
    pub egress_dlp_blocks_total: AtomicU64,
    pub circuit_breaker_trips_total: AtomicU64,
    pub stale_reservations_reaped_total: AtomicU64,
    pub mesh_failovers_total: AtomicU64,
    pub sanitized_payloads_total: AtomicU64,
    pub mcp_pin_mismatches_total: AtomicU64,
    pub approvals_enqueued_total: AtomicU64,
}

impl TelemetryMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn render_prometheus(&self, summary: &SpendSummary, global_frozen: bool) -> String {
        format!(
            concat!(
                "# HELP sovereign_spend_requests_total Total HTTP proxy requests received\n",
                "# TYPE sovereign_spend_requests_total counter\n",
                "sovereign_spend_requests_total {}\n",
                "# HELP sovereign_spend_requests_settled_total Total requests settled to hash-chained ledger\n",
                "# TYPE sovereign_spend_requests_settled_total counter\n",
                "sovereign_spend_requests_settled_total {}\n",
                "# HELP sovereign_spend_blocked_total Requests blocked by execution-boundary policy\n",
                "# TYPE sovereign_spend_blocked_total counter\n",
                "sovereign_spend_blocked_total{{reason=\"budget_exceeded\"}} {}\n",
                "sovereign_spend_blocked_total{{reason=\"per_call_cap\"}} {}\n",
                "sovereign_spend_blocked_total{{reason=\"loop_breaker\"}} {}\n",
                "sovereign_spend_blocked_total{{reason=\"upstream_denied\"}} {}\n",
                "sovereign_spend_blocked_total{{reason=\"agent_model_denied\"}} {}\n",
                "sovereign_spend_blocked_total{{reason=\"emergency_freeze\"}} {}\n",
                "sovereign_spend_blocked_total{{reason=\"rate_limited\"}} {}\n",
                "sovereign_spend_blocked_total{{reason=\"egress_dlp\"}} {}\n",
                "# HELP sovereign_spend_egress_dlp_redactions_total Outbound secrets redacted by Egress DLP\n",
                "# TYPE sovereign_spend_egress_dlp_redactions_total counter\n",
                "sovereign_spend_egress_dlp_redactions_total {}\n",
                "# HELP sovereign_spend_circuit_breaker_trips_total Upstream circuit breaker trips\n",
                "# TYPE sovereign_spend_circuit_breaker_trips_total counter\n",
                "sovereign_spend_circuit_breaker_trips_total {}\n",
                "# HELP sovereign_spend_stale_reservations_reaped_total Abandoned reservations reclaimed\n",
                "# TYPE sovereign_spend_stale_reservations_reaped_total counter\n",
                "sovereign_spend_stale_reservations_reaped_total {}\n",
                "# HELP sovereign_spend_mesh_failovers_total Requests failed over to local Mesh LLM\n",
                "# TYPE sovereign_spend_mesh_failovers_total counter\n",
                "sovereign_spend_mesh_failovers_total {}\n",
                "# HELP sovereign_spend_sanitized_payloads_total Payloads with neutralized prompt injections\n",
                "# TYPE sovereign_spend_sanitized_payloads_total counter\n",
                "sovereign_spend_sanitized_payloads_total {}\n",
                "# HELP sovereign_spend_mcp_pin_mismatches_total MCP tools/list SHA-256 pin drift blocks\n",
                "# TYPE sovereign_spend_mcp_pin_mismatches_total counter\n",
                "sovereign_spend_mcp_pin_mismatches_total {}\n",
                "# HELP sovereign_spend_approvals_enqueued_total Transactions parked for human approval\n",
                "# TYPE sovereign_spend_approvals_enqueued_total counter\n",
                "sovereign_spend_approvals_enqueued_total {}\n",
                "# HELP sovereign_spend_emergency_frozen 1 if global emergency kill-switch is active else 0\n",
                "# TYPE sovereign_spend_emergency_frozen gauge\n",
                "sovereign_spend_emergency_frozen {}\n",
                "# HELP sovereign_spend_daily_micro_usd Active UTC daily spend in micro-USD\n",
                "# TYPE sovereign_spend_daily_micro_usd gauge\n",
                "sovereign_spend_daily_micro_usd {}\n",
                "# HELP sovereign_spend_monthly_micro_usd Active UTC monthly spend in micro-USD\n",
                "# TYPE sovereign_spend_monthly_micro_usd gauge\n",
                "sovereign_spend_monthly_micro_usd {}\n",
                "# HELP sovereign_spend_pending_approvals Current pending items in human-approval queue\n",
                "# TYPE sovereign_spend_pending_approvals gauge\n",
                "sovereign_spend_pending_approvals {}\n",
                "# HELP sovereign_spend_verified_chain_rows Total verified SHA-256 hash-chained ledger rows\n",
                "# TYPE sovereign_spend_verified_chain_rows gauge\n",
                "sovereign_spend_verified_chain_rows {}\n"
            ),
            self.requests_total.load(Ordering::Relaxed),
            self.requests_settled_total.load(Ordering::Relaxed),
            self.blocked_budget_total.load(Ordering::Relaxed),
            self.blocked_per_call_total.load(Ordering::Relaxed),
            self.blocked_loop_total.load(Ordering::Relaxed),
            self.blocked_upstream_total.load(Ordering::Relaxed),
            self.blocked_agent_model_total.load(Ordering::Relaxed),
            self.blocked_emergency_freeze_total.load(Ordering::Relaxed),
            self.blocked_rate_limit_total.load(Ordering::Relaxed),
            self.egress_dlp_blocks_total.load(Ordering::Relaxed),
            self.egress_dlp_redactions_total.load(Ordering::Relaxed),
            self.circuit_breaker_trips_total.load(Ordering::Relaxed),
            self.stale_reservations_reaped_total.load(Ordering::Relaxed),
            self.mesh_failovers_total.load(Ordering::Relaxed),
            self.sanitized_payloads_total.load(Ordering::Relaxed),
            self.mcp_pin_mismatches_total.load(Ordering::Relaxed),
            self.approvals_enqueued_total.load(Ordering::Relaxed),
            if global_frozen { 1 } else { 0 },
            summary.daily_spend_micro_usd,
            summary.monthly_spend_micro_usd,
            summary.pending_approvals,
            summary.verified_chain_rows,
        )
    }
}

/// Non-blocking webhook alert dispatcher (Slack / Discord / PagerDuty / generic JSON webhook).
pub fn emit_security_webhook(
    client: reqwest::Client,
    webhook_url: Option<String>,
    event_type: &'static str,
    severity: &'static str,
    details: Value,
) {
    let Some(url) = webhook_url else {
        return;
    };
    if url.trim().is_empty() {
        return;
    }
    tokio::spawn(async move {
        let payload = json!({
            "service": "sovereign-spend",
            "event": event_type,
            "severity": severity,
            "timestamp_utc": Utc::now().to_rfc3339(),
            "text": format!("[sovereign-spend][{severity}] {event_type}: {details}"),
            "details": details,
        });
        if let Err(err) = client.post(&url).json(&payload).send().await {
            warn!(webhook = %url, error = %err, "failed to deliver security alert webhook");
        }
    });
}
