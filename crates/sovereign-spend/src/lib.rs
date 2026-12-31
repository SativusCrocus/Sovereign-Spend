//! `sovereign-spend`: Zero-custody execution-boundary spend firewall, Ed25519-signed policy
//! engine, outbound Egress DLP, RFC-6962 Merkle audit checkpoints, MCP `tools/list` SHA-256
//! pinning guard, multi-pass prompt-injection sanitizer, Prometheus telemetry, and hash-chained
//! attribution proxy.

pub mod audit_proof;
pub mod crypto_policy;
pub mod egress_dlp;
pub mod ledger;
pub mod metrics;
pub mod policy;
pub mod proxy_http;
pub mod proxy_mcp;
pub mod resilience;
pub mod sanitizer;
