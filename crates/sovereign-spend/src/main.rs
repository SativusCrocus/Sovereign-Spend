use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::io::BufReader;
use tracing_subscriber::EnvFilter;

use sovereign_spend::audit_proof::{
    sign_ledger_checkpoint, verify_ledger_checkpoint, SignedLedgerCheckpoint,
};
use sovereign_spend::crypto_policy::{sign_policy_bytes, verify_policy_bytes, write_keypair_files};
use sovereign_spend::ledger::SpendLedger;
use sovereign_spend::policy::ExecutionBoundaryPolicy;
use sovereign_spend::proxy_http::{run_proxy_servers_with_state, ProxyState};
use sovereign_spend::proxy_mcp::{pin_mcp_server, run_mcp_stdio_proxy};

#[derive(Debug, Parser)]
#[command(
    name = "sovereign-spend",
    version,
    about = "Zero-custody Execution-Boundary Spend Firewall, Ed25519 Policy Guard, MCP SHA-256 Pinning Proxy & Hash-Chained Ledger"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Csv,
    Jsonl,
    Camt053,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generates a hardened default policy.toml and optionally pins initial MCP manifest hashes.
    Init {
        #[arg(long, default_value = "policy.toml")]
        output: PathBuf,
        #[arg(long, default_value = "default-mcp")]
        server_id: String,
        #[arg(last = true)]
        mcp_cmd: Vec<String>,
    },
    /// Generates an Ed25519 keypair for signing policy.toml files (0600 secret key permissions).
    Keygen {
        #[arg(long, default_value = "policy.key")]
        secret: PathBuf,
        #[arg(long, default_value = "policy.pub")]
        public: PathBuf,
    },
    /// Signs policy.toml with an Ed25519 secret key, writing detached policy.toml.sig.
    SignPolicy {
        #[arg(long, default_value = "policy.toml")]
        config: PathBuf,
        #[arg(long, default_value = "policy.key")]
        secret: PathBuf,
    },
    /// Verifies policy.toml against its detached Ed25519 signature (policy.toml.sig).
    VerifyPolicy {
        #[arg(long, default_value = "policy.toml")]
        config: PathBuf,
        #[arg(long, default_value = "policy.pub")]
        public: PathBuf,
    },
    /// Starts the HTTP reverse proxy (127.0.0.1:8787) and authenticated Admin/Approval/Metrics API (127.0.0.1:8788).
    Proxy {
        #[arg(long, default_value = "policy.toml")]
        config: PathBuf,
        /// Optional Ed25519 public key file; when set, refuses to boot unless policy.toml.sig verifies.
        #[arg(long)]
        policy_pubkey: Option<PathBuf>,
        #[arg(long, default_value = "ledger.db")]
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:8788")]
        admin_listen: SocketAddr,
        /// Random bearer token for all admin routes. Prefer SOVEREIGN_ADMIN_TOKEN.
        #[arg(
            long,
            env = "SOVEREIGN_ADMIN_TOKEN",
            hide_env_values = true,
            hide = true
        )]
        admin_token: Option<String>,
    },
    /// Transparent stdio JSON-RPC 2.0 MCP child-process wrapper.
    McpWrap {
        #[arg(long, default_value = "policy.toml")]
        config: PathBuf,
        #[arg(long)]
        policy_pubkey: Option<PathBuf>,
        #[arg(long, default_value = "ledger.db")]
        db: PathBuf,
        #[arg(long, default_value = "default-mcp")]
        server_id: String,
        #[arg(required = true, last = true)]
        cmd: Vec<String>,
    },
    /// Verifies the unbroken SHA-256 hash chain across every row in ledger.db.
    VerifyLedger {
        #[arg(long, default_value = "ledger.db")]
        db: PathBuf,
    },
    /// Signs an Ed25519 Signed Tree Head (Merkle root checkpoint) over ledger.db for external WORM auditability.
    Checkpoint {
        #[arg(long, default_value = "ledger.db")]
        db: PathBuf,
        #[arg(long, default_value = "policy.key")]
        secret: PathBuf,
        #[arg(long, default_value = "checkpoint.json")]
        output: PathBuf,
    },
    /// Verifies an Ed25519 Signed Ledger Checkpoint against ledger.db and an operator public key.
    VerifyCheckpoint {
        #[arg(long, default_value = "ledger.db")]
        db: PathBuf,
        #[arg(long, default_value = "checkpoint.json")]
        checkpoint: PathBuf,
        #[arg(long, default_value = "policy.pub")]
        public: PathBuf,
    },
    /// Exports ledger records in CSV, JSONL, or ISO 20022 camt.053 XML format.
    Export {
        #[arg(long, value_enum)]
        format: ExportFormat,
        #[arg(long, default_value = "ledger.db")]
        db: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

fn load_policy(
    config: &PathBuf,
    pubkey_path: Option<&PathBuf>,
) -> anyhow::Result<(ExecutionBoundaryPolicy, Option<String>)> {
    if let Some(pk_path) = pubkey_path {
        let pk_b64 = std::fs::read_to_string(pk_path)?.trim().to_string();
        let policy = ExecutionBoundaryPolicy::from_file_verified(config, &pk_b64)?;
        Ok((policy, Some(pk_b64)))
    } else {
        let policy = ExecutionBoundaryPolicy::from_file(config)?;
        Ok((policy, None))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Init {
            output,
            server_id,
            mcp_cmd,
        } => {
            let mut policy = ExecutionBoundaryPolicy::hardened_default();
            if !mcp_cmd.is_empty() {
                let pins = pin_mcp_server(&server_id, &mcp_cmd[0], &mcp_cmd[1..]).await?;
                for (k, v) in pins {
                    policy.mcp_pinning.pinned_tools.insert(k, v);
                }
            }
            let rendered = policy.to_toml_string()?;
            std::fs::write(&output, rendered)?;
            println!(
                "Initialized hardened policy at {} ({} pinned MCP tools)",
                output.display(),
                policy.mcp_pinning.pinned_tools.len()
            );
        }
        Commands::Keygen { secret, public } => {
            let kp = write_keypair_files(&secret, &public)?;
            println!(
                "Generated Ed25519 policy keypair:\n  secret (0600): {}\n  public:        {}\n  pubkey_b64:    {}",
                secret.display(),
                public.display(),
                kp.public_key_b64
            );
        }
        Commands::SignPolicy { config, secret } => {
            let policy_bytes = std::fs::read(&config)?;
            // Ensure policy parses cleanly before signing
            let policy_str = std::str::from_utf8(&policy_bytes)?;
            let _ = ExecutionBoundaryPolicy::from_toml_str(policy_str)?;
            let sk_b64 = std::fs::read_to_string(&secret)?;
            let sig_b64 = sign_policy_bytes(&policy_bytes, &sk_b64)?;
            let sig_path = format!("{}.sig", config.display());
            std::fs::write(&sig_path, format!("{sig_b64}\n"))?;
            println!("Signed {} -> {}", config.display(), sig_path);
        }
        Commands::VerifyPolicy { config, public } => {
            let policy_bytes = std::fs::read(&config)?;
            let sig_path = format!("{}.sig", config.display());
            let sig_b64 = std::fs::read_to_string(&sig_path)?;
            let pk_b64 = std::fs::read_to_string(&public)?;
            verify_policy_bytes(&policy_bytes, &sig_b64, &pk_b64)?;
            println!("OK: Ed25519 signature verified for {}", config.display());
        }
        Commands::Proxy {
            config,
            policy_pubkey,
            db,
            listen,
            admin_listen,
            admin_token,
        } => {
            if !listen.ip().is_loopback() || !admin_listen.ip().is_loopback() {
                tracing::warn!(
                    %listen,
                    %admin_listen,
                    "binding outside 127.0.0.1 — ensure this runs strictly inside a private VPC"
                );
            }
            let (policy, pk_b64) = load_policy(&config, policy_pubkey.as_ref())?;
            let ledger = SpendLedger::open(&db)?;
            let token = admin_token.ok_or_else(|| anyhow::anyhow!("Set SOVEREIGN_ADMIN_TOKEN"))?;
            anyhow::ensure!(
                token.len() >= 32 && token.bytes().all(|b| b.is_ascii_graphic()),
                "Set a random admin token with at least 32 printable non-space ASCII characters"
            );
            let state = ProxyState::new(policy, ledger)
                .with_admin_token(token)
                .with_reload_source(config, pk_b64);
            run_proxy_servers_with_state(state, listen, admin_listen).await?;
        }
        Commands::McpWrap {
            config,
            policy_pubkey,
            db,
            server_id,
            cmd,
        } => {
            let (policy, _) = load_policy(&config, policy_pubkey.as_ref())?;
            let ledger = SpendLedger::open(&db)?;
            let stdin = BufReader::new(tokio::io::stdin());
            let stdout = tokio::io::stdout();
            run_mcp_stdio_proxy(
                &policy,
                &ledger,
                &server_id,
                &cmd[0],
                &cmd[1..],
                None,
                stdin,
                stdout,
            )
            .await?;
        }
        Commands::VerifyLedger { db } => {
            let ledger = SpendLedger::open(&db)?;
            let verified_rows = ledger.verify_chain()?;
            println!(
                "OK: Verified unbroken SHA-256 hash chain across {verified_rows} ledger entries in {}",
                db.display()
            );
        }
        Commands::Checkpoint { db, secret, output } => {
            let ledger = SpendLedger::open(&db)?;
            ledger.verify_chain()?;
            let rows = ledger.list_entries()?;
            let sk_b64 = std::fs::read_to_string(&secret)?;
            let ckpt = sign_ledger_checkpoint(&rows, &sk_b64)?;
            let rendered = serde_json::to_string_pretty(&ckpt)?;
            std::fs::write(&output, rendered)?;
            println!(
                "Signed ledger checkpoint ({} entries, merkle_root={}) -> {}",
                ckpt.entry_count,
                ckpt.merkle_root,
                output.display()
            );
        }
        Commands::VerifyCheckpoint {
            db,
            checkpoint,
            public,
        } => {
            let ledger = SpendLedger::open(&db)?;
            ledger.verify_chain()?;
            let rows = ledger.list_entries()?;
            let ckpt: SignedLedgerCheckpoint =
                serde_json::from_str(&std::fs::read_to_string(&checkpoint)?)?;
            let pk_b64 = std::fs::read_to_string(&public)?;
            verify_ledger_checkpoint(&ckpt, &rows, &pk_b64)?;
            println!(
                "OK: Verified Ed25519 checkpoint (entries={}, merkle_root={}) against {}",
                ckpt.entry_count,
                ckpt.merkle_root,
                db.display()
            );
        }
        Commands::Export { format, db, output } => {
            let ledger = SpendLedger::open(&db)?;
            ledger.verify_chain()?;
            let rendered = match format {
                ExportFormat::Csv => ledger.export_csv()?,
                ExportFormat::Jsonl => ledger.export_jsonl()?,
                ExportFormat::Camt053 => ledger.export_camt053()?,
            };
            if let Some(out_path) = output {
                std::fs::write(&out_path, rendered)?;
                println!("Exported ledger to {}", out_path.display());
            } else {
                print!("{rendered}");
            }
        }
    }

    Ok(())
}
