use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto_policy::{verify_policy_bytes, CryptoPolicyError};
use crate::egress_dlp::EgressDlpMode;

pub const POLICY_VERSION: &str = "1.0";
pub const MICRO_USD_PER_USD: f64 = 1_000_000.0;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse policy TOML: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("failed to serialize policy TOML: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("cryptographic policy verification failed: {0}")]
    Crypto(#[from] CryptoPolicyError),
    #[error("unsupported policy version '{0}', expected '{POLICY_VERSION}'")]
    UnsupportedVersion(String),
    #[error("invalid policy constraint: {0}")]
    InvalidConstraint(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopAction {
    Block,
    FallbackLocalMesh,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopBreakerConfig {
    pub max_identical_calls_per_min: u32,
    pub max_tokens_per_task: u64,
    pub action_on_trip: LoopAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPinningConfig {
    pub enforce_manifest_hash: bool,
    pub strip_untrusted_memos: bool,
    #[serde(default)]
    pub pinned_tools: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamsConfig {
    pub openai_base_url: String,
    pub anthropic_base_url: String,
    pub local_mesh_base_url: String,
}

impl Default for UpstreamsConfig {
    fn default() -> Self {
        Self {
            openai_base_url: "https://api.openai.com".to_string(),
            anthropic_base_url: "https://api.anthropic.com".to_string(),
            local_mesh_base_url: "http://127.0.0.1:9337".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPricing {
    /// Cost per 1,000,000 input/prompt tokens in USD.
    pub input_usd_per_mtok: f64,
    /// Cost per 1,000,000 output/completion tokens in USD.
    pub output_usd_per_mtok: f64,
}

/// Optional per-agent execution-boundary override (`[agents.<agent_id>]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentQuota {
    pub max_call_usd: Option<f64>,
    pub daily_cap_usd: f64,
    #[serde(default)]
    pub allowed_models: Vec<String>,
    #[serde(default)]
    pub max_requests_per_min: Option<u32>,
}

fn default_max_rpm() -> u32 {
    120
}

fn default_reservation_ttl_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionBoundaryPolicy {
    pub version: String,
    pub max_call_usd: f64,
    pub daily_cap_usd: f64,
    pub monthly_cap_usd: f64,
    pub human_approval_threshold_usd: f64,
    pub loop_breaker: LoopBreakerConfig,
    pub mcp_pinning: McpPinningConfig,
    pub allowed_upstreams: Vec<String>,
    #[serde(default)]
    pub upstreams: UpstreamsConfig,
    #[serde(default = "default_pricing")]
    pub pricing: BTreeMap<String, ModelPricing>,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentQuota>,
    #[serde(default)]
    pub alert_webhook_url: Option<String>,
    #[serde(default)]
    pub egress_dlp_mode: EgressDlpMode,
    #[serde(default = "default_max_rpm")]
    pub max_requests_per_min: u32,
    #[serde(default = "default_reservation_ttl_secs")]
    pub reservation_ttl_secs: u64,
}

pub fn default_pricing() -> BTreeMap<String, ModelPricing> {
    let mut map = BTreeMap::new();
    map.insert(
        "default".to_string(),
        ModelPricing {
            input_usd_per_mtok: 3.00,
            output_usd_per_mtok: 15.00,
        },
    );
    map.insert(
        "gpt-4o".to_string(),
        ModelPricing {
            input_usd_per_mtok: 2.50,
            output_usd_per_mtok: 10.00,
        },
    );
    map.insert(
        "claude-sonnet-4-20250514".to_string(),
        ModelPricing {
            input_usd_per_mtok: 3.00,
            output_usd_per_mtok: 15.00,
        },
    );
    map.insert(
        "mesh-local".to_string(),
        ModelPricing {
            input_usd_per_mtok: 0.0,
            output_usd_per_mtok: 0.0,
        },
    );
    map
}

impl ExecutionBoundaryPolicy {
    /// Generates a hardened default `ExecutionBoundaryPolicy` v1.0.
    pub fn hardened_default() -> Self {
        Self {
            version: POLICY_VERSION.to_string(),
            max_call_usd: 2.50,
            daily_cap_usd: 25.00,
            monthly_cap_usd: 250.00,
            human_approval_threshold_usd: 5.00,
            loop_breaker: LoopBreakerConfig {
                max_identical_calls_per_min: 3,
                max_tokens_per_task: 120_000,
                action_on_trip: LoopAction::FallbackLocalMesh,
            },
            mcp_pinning: McpPinningConfig {
                enforce_manifest_hash: true,
                strip_untrusted_memos: true,
                pinned_tools: BTreeMap::new(),
            },
            allowed_upstreams: vec![
                "https://api.openai.com".to_string(),
                "https://api.anthropic.com".to_string(),
                "http://127.0.0.1:9337".to_string(),
            ],
            upstreams: UpstreamsConfig::default(),
            pricing: default_pricing(),
            agents: BTreeMap::new(),
            alert_webhook_url: None,
            egress_dlp_mode: EgressDlpMode::Redact,
            max_requests_per_min: default_max_rpm(),
            reservation_ttl_secs: default_reservation_ttl_secs(),
        }
    }

    pub fn from_toml_str(input: &str) -> Result<Self, PolicyError> {
        let policy: Self = toml::from_str(input)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, PolicyError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Loads `policy.toml` after verifying its detached `<path>.sig` Ed25519 signature.
    pub fn from_file_verified<P: AsRef<Path>>(
        path: P,
        public_key_b64: &str,
    ) -> Result<Self, PolicyError> {
        let policy_bytes = std::fs::read(path.as_ref())?;
        let sig_path = format!("{}.sig", path.as_ref().display());
        let sig_b64 = std::fs::read_to_string(&sig_path)?;
        verify_policy_bytes(&policy_bytes, &sig_b64, public_key_b64)?;
        let raw = String::from_utf8(policy_bytes)
            .map_err(|e| PolicyError::InvalidConstraint(format!("non-UTF8 policy: {e}")))?;
        Self::from_toml_str(&raw)
    }

    pub fn to_toml_string(&self) -> Result<String, PolicyError> {
        self.validate()?;
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.version != POLICY_VERSION {
            return Err(PolicyError::UnsupportedVersion(self.version.clone()));
        }
        if !(self.max_call_usd.is_finite() && self.max_call_usd > 0.0) {
            return Err(PolicyError::InvalidConstraint(
                "max_call_usd must be finite and > 0".to_string(),
            ));
        }
        if !(self.daily_cap_usd.is_finite() && self.daily_cap_usd >= self.max_call_usd) {
            return Err(PolicyError::InvalidConstraint(
                "daily_cap_usd must be >= max_call_usd".to_string(),
            ));
        }
        if !(self.monthly_cap_usd.is_finite() && self.monthly_cap_usd >= self.daily_cap_usd) {
            return Err(PolicyError::InvalidConstraint(
                "monthly_cap_usd must be >= daily_cap_usd".to_string(),
            ));
        }
        if !(self.human_approval_threshold_usd.is_finite()
            && self.human_approval_threshold_usd >= 0.0)
        {
            return Err(PolicyError::InvalidConstraint(
                "human_approval_threshold_usd must be >= 0".to_string(),
            ));
        }
        if self.loop_breaker.max_identical_calls_per_min == 0 {
            return Err(PolicyError::InvalidConstraint(
                "loop_breaker.max_identical_calls_per_min must be >= 1".to_string(),
            ));
        }
        if self.allowed_upstreams.is_empty() {
            return Err(PolicyError::InvalidConstraint(
                "allowed_upstreams must contain at least one upstream origin".to_string(),
            ));
        }
        for (tool, hash) in &self.mcp_pinning.pinned_tools {
            if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(PolicyError::InvalidConstraint(format!(
                    "pinned_tools['{tool}'] must be a 64-character hex SHA-256 digest"
                )));
            }
        }
        for (agent_id, quota) in &self.agents {
            if !(quota.daily_cap_usd.is_finite() && quota.daily_cap_usd > 0.0) {
                return Err(PolicyError::InvalidConstraint(format!(
                    "agents.{agent_id}.daily_cap_usd must be > 0"
                )));
            }
            if quota.daily_cap_usd > self.daily_cap_usd {
                return Err(PolicyError::InvalidConstraint(format!(
                    "agents.{agent_id}.daily_cap_usd cannot exceed global daily_cap_usd"
                )));
            }
        }
        Ok(())
    }

    pub fn usd_to_micro_usd(usd: f64) -> u64 {
        if !usd.is_finite() || usd <= 0.0 {
            0
        } else {
            (usd * MICRO_USD_PER_USD).round() as u64
        }
    }

    pub fn max_call_micro_usd(&self) -> u64 {
        Self::usd_to_micro_usd(self.max_call_usd)
    }

    pub fn effective_max_call_micro_usd(&self, agent_id: &str) -> u64 {
        if let Some(q) = self.agents.get(agent_id) {
            if let Some(override_max) = q.max_call_usd {
                return Self::usd_to_micro_usd(override_max).min(self.max_call_micro_usd());
            }
        }
        self.max_call_micro_usd()
    }

    pub fn effective_max_rpm(&self, agent_id: &str) -> u32 {
        if let Some(q) = self.agents.get(agent_id) {
            if let Some(rpm) = q.max_requests_per_min {
                return rpm.min(self.max_requests_per_min.max(1));
            }
        }
        self.max_requests_per_min
    }

    pub fn agent_daily_cap_micro_usd(&self, agent_id: &str) -> Option<u64> {
        self.agents
            .get(agent_id)
            .map(|q| Self::usd_to_micro_usd(q.daily_cap_usd))
    }

    pub fn is_model_allowed_for_agent(&self, agent_id: &str, model: &str) -> bool {
        if let Some(q) = self.agents.get(agent_id) {
            if !q.allowed_models.is_empty() {
                return q.allowed_models.iter().any(|m| m == model);
            }
        }
        true
    }

    pub fn daily_cap_micro_usd(&self) -> u64 {
        Self::usd_to_micro_usd(self.daily_cap_usd)
    }

    pub fn monthly_cap_micro_usd(&self) -> u64 {
        Self::usd_to_micro_usd(self.monthly_cap_usd)
    }

    pub fn human_approval_threshold_micro_usd(&self) -> u64 {
        Self::usd_to_micro_usd(self.human_approval_threshold_usd)
    }

    pub fn is_upstream_allowed(&self, target_url: &str) -> bool {
        let normalized = target_url.trim_end_matches('/');
        self.allowed_upstreams.iter().any(|allowed| {
            let prefix = allowed.trim_end_matches('/');
            normalized == prefix || normalized.starts_with(&format!("{prefix}/"))
        })
    }

    pub fn compute_token_cost_micro_usd(
        &self,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) -> u64 {
        let rate = self
            .pricing
            .get(model)
            .or_else(|| self.pricing.get("default"))
            .cloned()
            .unwrap_or(ModelPricing {
                input_usd_per_mtok: 3.0,
                output_usd_per_mtok: 15.0,
            });
        let micro = (prompt_tokens as f64) * rate.input_usd_per_mtok
            + (completion_tokens as f64) * rate.output_usd_per_mtok;
        micro.ceil().max(0.0) as u64
    }
}
