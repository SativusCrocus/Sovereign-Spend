use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum PolicyViolation {
    #[error("duplicate idempotency key")]
    DuplicateRequest,
    #[error("budget exceeded ({window}): current={current_micro_usd} + requested={requested_micro_usd} > cap={cap_micro_usd} micro-USD")]
    BudgetExceeded {
        window: &'static str,
        current_micro_usd: u64,
        requested_micro_usd: u64,
        cap_micro_usd: u64,
    },
    #[error("per-call cap exceeded: requested={requested_micro_usd} > max_call={max_call_micro_usd} micro-USD")]
    PerCallCapExceeded {
        requested_micro_usd: u64,
        max_call_micro_usd: u64,
    },
    #[error("reservation '{0}' not found")]
    ReservationNotFound(String),
    #[error("invalid reservation state transition for '{reservation_id}': {from} -> {to}")]
    InvalidTransition {
        reservation_id: String,
        from: String,
        to: String,
    },
    #[error("ledger hash chain tampered at seq {seq}: expected {expected}, found {actual}")]
    TamperedLedger {
        seq: i64,
        expected: String,
        actual: String,
    },
    #[error("reservation table mismatch against hash-chained ledger for '{reservation_id}': {detail}")]
    TamperedReservation {
        reservation_id: String,
        detail: String,
    },
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReservationId(pub String);

impl std::fmt::Display for ReservationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerReceipt {
    pub seq: i64,
    pub reservation_id: String,
    pub agent_id: String,
    pub status: String,
    pub reserved_micro_usd: u64,
    pub settled_micro_usd: u64,
    pub released_headroom_micro_usd: u64,
    pub human_approval_required: bool,
    pub prev_hash: String,
    pub entry_hash: String,
    pub timestamp_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerRow {
    pub seq: i64,
    pub reservation_id: String,
    pub event_type: String,
    pub agent_id: String,
    pub amount_micro_usd: u64,
    pub status: String,
    pub timestamp_utc: String,
    pub metadata_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalItem {
    pub approval_id: String,
    pub reservation_id: Option<String>,
    pub agent_id: String,
    pub kind: String,
    pub amount_micro_usd: u64,
    pub payload_json: String,
    pub status: String,
    pub created_at_utc: String,
    pub decided_at_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendSummary {
    pub utc_day: String,
    pub utc_month: String,
    pub daily_spend_micro_usd: u64,
    pub monthly_spend_micro_usd: u64,
    pub pending_approvals: u64,
    pub verified_chain_rows: u64,
}

/// Deterministic canonical JSON (recursively sorts all object keys).
pub fn canonical_json_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json_string).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let pairs: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let k_json = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                    let v_json = canonical_json_string(&map[k]);
                    format!("{k_json}:{v_json}")
                })
                .collect();
            format!("{{{}}}", pairs.join(","))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    prev_hash: &str,
    reservation_id: &str,
    event_type: &str,
    agent_id: &str,
    amount_micro_usd: u64,
    status: &str,
    timestamp_utc: &str,
    metadata_canonical: &str,
) -> String {
    let canonical_payload = serde_json::json!({
        "reservation_id": reservation_id,
        "event_type": event_type,
        "agent_id": agent_id,
        "amount_micro_usd": amount_micro_usd,
        "status": status,
        "timestamp_utc": timestamp_utc,
        "metadata_canonical": metadata_canonical,
    });
    let canonical_str = canonical_json_string(&canonical_payload);
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical_str.as_bytes());
    hex::encode(hasher.finalize())
}

/// Single-writer SQLite WAL budget reservation & hash-chained attribution ledger.
#[derive(Clone)]
pub struct SpendLedger {
    conn: Arc<Mutex<Connection>>,
}

impl SpendLedger {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, PolicyViolation> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path_ref)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path_ref.exists() {
                std::fs::set_permissions(path_ref, std::fs::Permissions::from_mode(0o600))?;
            }
        }

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS reservations (
                 reservation_id TEXT PRIMARY KEY,
                 idempotency_key TEXT UNIQUE NOT NULL,
                 agent_id TEXT NOT NULL,
                 reserved_micro_usd INTEGER NOT NULL,
                 settled_micro_usd INTEGER,
                 status TEXT NOT NULL,
                 utc_day TEXT NOT NULL,
                 utc_month TEXT NOT NULL,
                 created_at_utc TEXT NOT NULL,
                 updated_at_utc TEXT NOT NULL,
                 metadata_json TEXT NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_res_day ON reservations(utc_day, status);
             CREATE INDEX IF NOT EXISTS idx_res_month ON reservations(utc_month, status);
             CREATE INDEX IF NOT EXISTS idx_res_agent_day ON reservations(agent_id, utc_day, status);

             CREATE TABLE IF NOT EXISTS ledger_entries (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 reservation_id TEXT NOT NULL,
                 event_type TEXT NOT NULL,
                 agent_id TEXT NOT NULL,
                 amount_micro_usd INTEGER NOT NULL,
                 status TEXT NOT NULL,
                 timestamp_utc TEXT NOT NULL,
                 metadata_json TEXT NOT NULL,
                 prev_hash TEXT NOT NULL,
                 entry_hash TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS approval_queue (
                 approval_id TEXT PRIMARY KEY,
                 reservation_id TEXT,
                 agent_id TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 amount_micro_usd INTEGER NOT NULL,
                 payload_json TEXT NOT NULL,
                 status TEXT NOT NULL,
                 created_at_utc TEXT NOT NULL,
                 decided_at_utc TEXT
             );

             CREATE TABLE IF NOT EXISTS control_state (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 updated_at_utc TEXT NOT NULL
             );",
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Atomically reserves budget inside a `BEGIN IMMEDIATE` transaction with `synchronous = FULL` (`fsync`).
    pub fn reserve_budget(
        &self,
        idempotency_key: &str,
        agent_id: &str,
        max_micro_usd: u64,
        max_call_micro_usd: u64,
        daily_cap_micro_usd: u64,
        monthly_cap_micro_usd: u64,
    ) -> Result<ReservationId, PolicyViolation> {
        self.reserve_budget_with_agent_cap(
            idempotency_key,
            agent_id,
            max_micro_usd,
            max_call_micro_usd,
            daily_cap_micro_usd,
            monthly_cap_micro_usd,
            None,
        )
    }

    /// Atomically enforces per-call, optional per-agent UTC daily, global UTC daily, and global UTC
    /// monthly caps inside a single `BEGIN IMMEDIATE` SQLite WAL transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_budget_with_agent_cap(
        &self,
        idempotency_key: &str,
        agent_id: &str,
        max_micro_usd: u64,
        max_call_micro_usd: u64,
        daily_cap_micro_usd: u64,
        monthly_cap_micro_usd: u64,
        agent_daily_cap_micro_usd: Option<u64>,
    ) -> Result<ReservationId, PolicyViolation> {
        if max_micro_usd > max_call_micro_usd {
            return Err(PolicyViolation::PerCallCapExceeded {
                requested_micro_usd: max_micro_usd,
                max_call_micro_usd,
            });
        }

        let mut conn = self.conn.lock().expect("ledger mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(_existing_id) = tx
            .query_row(
                "SELECT reservation_id FROM reservations WHERE idempotency_key = ?1",
                params![idempotency_key],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            return Err(PolicyViolation::DuplicateRequest);
        }

        let now = Utc::now();
        let utc_day = now.format("%Y-%m-%d").to_string();
        let utc_month = now.format("%Y-%m").to_string();
        let ts = now.to_rfc3339();

        // 1. Optional per-agent daily quota check
        if let Some(agent_cap) = agent_daily_cap_micro_usd {
            let agent_spent: i64 = tx.query_row(
                "SELECT COALESCE(SUM(
                    CASE
                        WHEN status = 'SETTLED' THEN COALESCE(settled_micro_usd, 0)
                        WHEN status IN ('RESERVED', 'PENDING_APPROVAL') THEN MAX(reserved_micro_usd, COALESCE(settled_micro_usd, 0))
                        ELSE 0
                    END
                ), 0) FROM reservations WHERE agent_id = ?1 AND utc_day = ?2",
                params![agent_id, utc_day],
                |row| row.get(0),
            )?;
            let agent_spent_u64 = agent_spent.max(0) as u64;
            if agent_spent_u64.saturating_add(max_micro_usd) > agent_cap {
                return Err(PolicyViolation::BudgetExceeded {
                    window: "agent_daily_utc",
                    current_micro_usd: agent_spent_u64,
                    requested_micro_usd: max_micro_usd,
                    cap_micro_usd: agent_cap,
                });
            }
        }

        // 2. Global UTC daily cap check
        let daily_spent: i64 = tx.query_row(
            "SELECT COALESCE(SUM(
                CASE
                    WHEN status = 'SETTLED' THEN COALESCE(settled_micro_usd, 0)
                    WHEN status IN ('RESERVED', 'PENDING_APPROVAL') THEN MAX(reserved_micro_usd, COALESCE(settled_micro_usd, 0))
                    ELSE 0
                END
            ), 0) FROM reservations WHERE utc_day = ?1",
            params![utc_day],
            |row| row.get(0),
        )?;
        let daily_spent_u64 = daily_spent.max(0) as u64;
        if daily_spent_u64.saturating_add(max_micro_usd) > daily_cap_micro_usd {
            return Err(PolicyViolation::BudgetExceeded {
                window: "daily_utc",
                current_micro_usd: daily_spent_u64,
                requested_micro_usd: max_micro_usd,
                cap_micro_usd: daily_cap_micro_usd,
            });
        }

        // 3. Global UTC monthly cap check
        let monthly_spent: i64 = tx.query_row(
            "SELECT COALESCE(SUM(
                CASE
                    WHEN status = 'SETTLED' THEN COALESCE(settled_micro_usd, 0)
                    WHEN status IN ('RESERVED', 'PENDING_APPROVAL') THEN MAX(reserved_micro_usd, COALESCE(settled_micro_usd, 0))
                    ELSE 0
                END
            ), 0) FROM reservations WHERE utc_month = ?1",
            params![utc_month],
            |row| row.get(0),
        )?;
        let monthly_spent_u64 = monthly_spent.max(0) as u64;
        if monthly_spent_u64.saturating_add(max_micro_usd) > monthly_cap_micro_usd {
            return Err(PolicyViolation::BudgetExceeded {
                window: "monthly_utc",
                current_micro_usd: monthly_spent_u64,
                requested_micro_usd: max_micro_usd,
                cap_micro_usd: monthly_cap_micro_usd,
            });
        }

        let res_id = Uuid::new_v4().to_string();
        let meta = canonical_json_string(&serde_json::json!({
            "idempotency_key": idempotency_key,
            "reserved_micro_usd": max_micro_usd
        }));

        tx.execute(
            "INSERT INTO reservations
             (reservation_id, idempotency_key, agent_id, reserved_micro_usd, settled_micro_usd,
              status, utc_day, utc_month, created_at_utc, updated_at_utc, metadata_json)
             VALUES (?1, ?2, ?3, ?4, NULL, 'RESERVED', ?5, ?6, ?7, ?7, ?8)",
            params![
                res_id,
                idempotency_key,
                agent_id,
                max_micro_usd as i64,
                utc_day,
                utc_month,
                ts,
                meta
            ],
        )?;

        Self::append_chain_row_tx(
            &tx,
            &res_id,
            "RESERVE",
            agent_id,
            max_micro_usd,
            "RESERVED",
            &ts,
            &meta,
        )?;

        tx.commit()?;
        Ok(ReservationId(res_id))
    }

    pub fn commit_settlement(
        &self,
        reservation_id: &ReservationId,
        actual_micro_usd: u64,
        human_approval_threshold_micro_usd: u64,
        metadata: Value,
    ) -> Result<LedgerReceipt, PolicyViolation> {
        let mut conn = self.conn.lock().expect("ledger mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, i64, String)> = tx
            .query_row(
                "SELECT agent_id, reserved_micro_usd, status FROM reservations WHERE reservation_id = ?1",
                params![reservation_id.0],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (agent_id, reserved_i64, current_status) = row
            .ok_or_else(|| PolicyViolation::ReservationNotFound(reservation_id.0.clone()))?;
        let reserved_micro_usd = reserved_i64.max(0) as u64;

        if current_status != "RESERVED" {
            return Err(PolicyViolation::InvalidTransition {
                reservation_id: reservation_id.0.clone(),
                from: current_status,
                to: "SETTLED".to_string(),
            });
        }

        let requires_approval = human_approval_threshold_micro_usd > 0
            && (actual_micro_usd > human_approval_threshold_micro_usd
                || reserved_micro_usd > human_approval_threshold_micro_usd);

        let target_status = if requires_approval {
            "PENDING_APPROVAL"
        } else {
            "SETTLED"
        };

        let ts = Utc::now().to_rfc3339();
        let meta_canonical = canonical_json_string(&metadata);

        tx.execute(
            "UPDATE reservations
             SET status = ?1, settled_micro_usd = ?2, updated_at_utc = ?3, metadata_json = ?4
             WHERE reservation_id = ?5",
            params![
                target_status,
                actual_micro_usd as i64,
                ts,
                meta_canonical,
                reservation_id.0
            ],
        )?;

        if requires_approval {
            let approval_id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO approval_queue
                 (approval_id, reservation_id, agent_id, kind, amount_micro_usd, payload_json, status, created_at_utc, decided_at_utc)
                 VALUES (?1, ?2, ?3, 'SETTLEMENT_HOLD', ?4, ?5, 'PENDING', ?6, NULL)",
                params![
                    approval_id,
                    reservation_id.0,
                    agent_id,
                    actual_micro_usd as i64,
                    meta_canonical,
                    ts
                ],
            )?;
        }

        let (seq, prev_hash, entry_hash) = Self::append_chain_row_tx(
            &tx,
            &reservation_id.0,
            if requires_approval {
                "HOLD_FOR_APPROVAL"
            } else {
                "SETTLE"
            },
            &agent_id,
            actual_micro_usd,
            target_status,
            &ts,
            &meta_canonical,
        )?;

        tx.commit()?;

        let released_headroom_micro_usd = reserved_micro_usd.saturating_sub(actual_micro_usd);
        Ok(LedgerReceipt {
            seq,
            reservation_id: reservation_id.0.clone(),
            agent_id,
            status: target_status.to_string(),
            reserved_micro_usd,
            settled_micro_usd: actual_micro_usd,
            released_headroom_micro_usd,
            human_approval_required: requires_approval,
            prev_hash,
            entry_hash,
            timestamp_utc: ts,
        })
    }

    pub fn release_reservation(
        &self,
        reservation_id: &ReservationId,
        reason: &str,
    ) -> Result<(), PolicyViolation> {
        let mut conn = self.conn.lock().expect("ledger mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT agent_id, status FROM reservations WHERE reservation_id = ?1",
                params![reservation_id.0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((agent_id, status)) = row else {
            return Err(PolicyViolation::ReservationNotFound(
                reservation_id.0.clone(),
            ));
        };
        if status != "RESERVED" {
            tx.commit()?;
            return Ok(());
        }
        let ts = Utc::now().to_rfc3339();
        let meta = canonical_json_string(&serde_json::json!({ "release_reason": reason }));
        tx.execute(
            "UPDATE reservations SET status = 'RELEASED', settled_micro_usd = 0, updated_at_utc = ?1, metadata_json = ?2 WHERE reservation_id = ?3",
            params![ts, meta, reservation_id.0],
        )?;
        Self::append_chain_row_tx(
            &tx,
            &reservation_id.0,
            "RELEASE",
            &agent_id,
            0,
            "RELEASED",
            &ts,
            &meta,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn enqueue_approval(
        &self,
        reservation_id: Option<&str>,
        agent_id: &str,
        kind: &str,
        amount_micro_usd: u64,
        payload: &Value,
    ) -> Result<ApprovalItem, PolicyViolation> {
        let mut conn = self.conn.lock().expect("ledger mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let approval_id = Uuid::new_v4().to_string();
        let ts = Utc::now().to_rfc3339();
        let payload_json = canonical_json_string(payload);
        // An unexecuted tool call is held explicitly, outside the stale reservation reaper.
        if let Some(id) = reservation_id {
            let updated = tx.execute(
                "UPDATE reservations SET status = 'PENDING_APPROVAL', settled_micro_usd = 0, updated_at_utc = ?1
                 WHERE reservation_id = ?2 AND agent_id = ?3 AND status = 'RESERVED' AND reserved_micro_usd = ?4",
                params![ts, id, agent_id, amount_micro_usd as i64],
            )?;
            if updated != 1 || kind != "MCP_TOOLS_CALL" {
                return Err(PolicyViolation::ReservationNotFound(id.to_string()));
            }
            Self::append_chain_row_tx(
                &tx, id, "MCP_HOLD", agent_id, 0, "PENDING_APPROVAL", &ts,
                &canonical_json_string(&serde_json::json!({"approval_id":approval_id})),
            )?;
        }
        tx.execute(
            "INSERT INTO approval_queue
             (approval_id, reservation_id, agent_id, kind, amount_micro_usd, payload_json, status, created_at_utc, decided_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'PENDING', ?7, NULL)",
            params![
                approval_id,
                reservation_id,
                agent_id,
                kind,
                amount_micro_usd as i64,
                payload_json,
                ts
            ],
        )?;
        tx.commit()?;
        Ok(ApprovalItem {
            approval_id,
            reservation_id: reservation_id.map(str::to_string),
            agent_id: agent_id.to_string(),
            kind: kind.to_string(),
            amount_micro_usd,
            payload_json,
            status: "PENDING".to_string(),
            created_at_utc: ts,
            decided_at_utc: None,
        })
    }

    pub fn list_approvals(&self, only_pending: bool) -> Result<Vec<ApprovalItem>, PolicyViolation> {
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        let sql = if only_pending {
            "SELECT approval_id, reservation_id, agent_id, kind, amount_micro_usd, payload_json, status, created_at_utc, decided_at_utc
             FROM approval_queue WHERE status = 'PENDING' ORDER BY created_at_utc ASC"
        } else {
            "SELECT approval_id, reservation_id, agent_id, kind, amount_micro_usd, payload_json, status, created_at_utc, decided_at_utc
             FROM approval_queue ORDER BY created_at_utc DESC"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| {
            Ok(ApprovalItem {
                approval_id: r.get(0)?,
                reservation_id: r.get(1)?,
                agent_id: r.get(2)?,
                kind: r.get(3)?,
                amount_micro_usd: r.get::<_, i64>(4)?.max(0) as u64,
                payload_json: r.get(5)?,
                status: r.get(6)?,
                created_at_utc: r.get(7)?,
                decided_at_utc: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn decide_approval(
        &self,
        approval_id: &str,
        approved: bool,
    ) -> Result<Option<ApprovalItem>, PolicyViolation> {
        let mut conn = self.conn.lock().expect("ledger mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<ApprovalItem> = tx
            .query_row(
                "SELECT approval_id, reservation_id, agent_id, kind, amount_micro_usd, payload_json, status, created_at_utc, decided_at_utc
                 FROM approval_queue WHERE approval_id = ?1 AND status = 'PENDING'",
                params![approval_id],
                |r| {
                    Ok(ApprovalItem {
                        approval_id: r.get(0)?,
                        reservation_id: r.get(1)?,
                        agent_id: r.get(2)?,
                        kind: r.get(3)?,
                        amount_micro_usd: r.get::<_, i64>(4)?.max(0) as u64,
                        payload_json: r.get(5)?,
                        status: r.get(6)?,
                        created_at_utc: r.get(7)?,
                        decided_at_utc: r.get(8)?,
                    })
                },
            )
            .optional()?;
        let Some(mut item) = existing else {
            return Ok(None);
        };
        let ts = Utc::now().to_rfc3339();
        let new_status = if approved { "APPROVED" } else { "DENIED" };
        tx.execute(
            "UPDATE approval_queue SET status = ?1, decided_at_utc = ?2 WHERE approval_id = ?3",
            params![new_status, ts, approval_id],
        )?;
        if let Some(ref res_id) = item.reservation_id {
            // Provider usage has already happened. A denial must never erase incurred costs.
            // Conversely an MCP call stopped before execution cannot be booked as a payment.
            let (res_status, settled_val) = if item.kind == "SETTLEMENT_HOLD" {
                ("SETTLED", item.amount_micro_usd as i64)
            } else {
                ("RELEASED", 0)
            };
            let changed = tx.execute(
                "UPDATE reservations SET status = ?1, settled_micro_usd = ?2, updated_at_utc = ?3
                 WHERE reservation_id = ?4 AND agent_id = ?5 AND status = 'PENDING_APPROVAL'",
                params![res_status, settled_val, ts, res_id, item.agent_id],
            )?;
            if changed != 1 {
                return Err(PolicyViolation::ReservationNotFound(res_id.clone()));
            }
            let meta = canonical_json_string(&serde_json::json!({
                "approval_id": approval_id,
                "decision": new_status
            }));
            Self::append_chain_row_tx(
                &tx,
                res_id,
                "APPROVAL_DECISION",
                &item.agent_id,
                settled_val.max(0) as u64,
                res_status,
                &ts,
                &meta,
            )?;
        }
        tx.commit()?;
        item.status = new_status.to_string();
        item.decided_at_utc = Some(ts);
        Ok(Some(item))
    }

    pub fn verify_chain(&self) -> Result<u64, PolicyViolation> {
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT seq, reservation_id, event_type, agent_id, amount_micro_usd, status,
                    timestamp_utc, metadata_json, prev_hash, entry_hash
             FROM ledger_entries ORDER BY seq ASC",
        )?;

        let rows = stmt.query_map([], |r| {
            Ok(LedgerRow {
                seq: r.get(0)?,
                reservation_id: r.get(1)?,
                event_type: r.get(2)?,
                agent_id: r.get(3)?,
                amount_micro_usd: r.get::<_, i64>(4)?.max(0) as u64,
                status: r.get(5)?,
                timestamp_utc: r.get(6)?,
                metadata_json: r.get(7)?,
                prev_hash: r.get(8)?,
                entry_hash: r.get(9)?,
            })
        })?;

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut count = 0u64;
        let mut latest_by_res: std::collections::HashMap<String, (String, u64)> =
            std::collections::HashMap::new();

        for (expected_seq, row_res) in (1i64..).zip(rows) {
            let row = row_res?;
            if row.seq != expected_seq {
                return Err(PolicyViolation::TamperedLedger {
                    seq: row.seq,
                    expected: format!("contiguous seq {expected_seq}"),
                    actual: format!("seq {}", row.seq),
                });
            }
            if row.prev_hash != expected_prev {
                return Err(PolicyViolation::TamperedLedger {
                    seq: row.seq,
                    expected: expected_prev,
                    actual: row.prev_hash,
                });
            }
            let recomputed = compute_entry_hash(
                &row.prev_hash,
                &row.reservation_id,
                &row.event_type,
                &row.agent_id,
                row.amount_micro_usd,
                &row.status,
                &row.timestamp_utc,
                &row.metadata_json,
            );
            if recomputed != row.entry_hash {
                return Err(PolicyViolation::TamperedLedger {
                    seq: row.seq,
                    expected: recomputed,
                    actual: row.entry_hash,
                });
            }

            latest_by_res.insert(
                row.reservation_id.clone(),
                (row.status.clone(), row.amount_micro_usd),
            );
            expected_prev = row.entry_hash;
            count += 1;
        }

        let mut res_stmt = conn.prepare(
            "SELECT reservation_id, status, reserved_micro_usd, settled_micro_usd FROM reservations",
        )?;
        let res_rows = res_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?.max(0) as u64,
                r.get::<_, Option<i64>>(3)?.map(|v| v.max(0) as u64),
            ))
        })?;
        for r in res_rows {
            let (res_id, status, reserved, settled) = r?;
            let Some((chain_status, chain_amount)) = latest_by_res.get(&res_id) else {
                return Err(PolicyViolation::TamperedReservation {
                    reservation_id: res_id,
                    detail: "reservation missing from hash-chained ledger_entries".to_string(),
                });
            };
            if chain_status != &status {
                return Err(PolicyViolation::TamperedReservation {
                    reservation_id: res_id,
                    detail: format!("status mismatch: table={status}, chain={chain_status}"),
                });
            }
            let effective_amount = if status == "RESERVED" {
                reserved
            } else {
                settled.unwrap_or(0)
            };
            if effective_amount != *chain_amount {
                return Err(PolicyViolation::TamperedReservation {
                    reservation_id: res_id,
                    detail: format!(
                        "amount mismatch: table={effective_amount}, chain={chain_amount}"
                    ),
                });
            }
        }

        Ok(count)
    }

    pub fn list_entries(&self) -> Result<Vec<LedgerRow>, PolicyViolation> {
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT seq, reservation_id, event_type, agent_id, amount_micro_usd, status,
                    timestamp_utc, metadata_json, prev_hash, entry_hash
             FROM ledger_entries ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], Self::map_ledger_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_recent_entries(&self, limit: usize) -> Result<Vec<LedgerRow>, PolicyViolation> {
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT seq, reservation_id, event_type, agent_id, amount_micro_usd, status,
                    timestamp_utc, metadata_json, prev_hash, entry_hash
             FROM ledger_entries ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], Self::map_ledger_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn map_ledger_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LedgerRow> {
        Ok(LedgerRow {
            seq: r.get(0)?,
            reservation_id: r.get(1)?,
            event_type: r.get(2)?,
            agent_id: r.get(3)?,
            amount_micro_usd: r.get::<_, i64>(4)?.max(0) as u64,
            status: r.get(5)?,
            timestamp_utc: r.get(6)?,
            metadata_json: r.get(7)?,
            prev_hash: r.get(8)?,
            entry_hash: r.get(9)?,
        })
    }

    pub fn summary(&self) -> Result<SpendSummary, PolicyViolation> {
        let verified_chain_rows = self.verify_chain()?;
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        let now = Utc::now();
        let utc_day = now.format("%Y-%m-%d").to_string();
        let utc_month = now.format("%Y-%m").to_string();

        let daily_spend_micro_usd: i64 = conn.query_row(
            "SELECT COALESCE(SUM(
                CASE
                    WHEN status = 'SETTLED' THEN COALESCE(settled_micro_usd, 0)
                    WHEN status IN ('RESERVED', 'PENDING_APPROVAL') THEN MAX(reserved_micro_usd, COALESCE(settled_micro_usd, 0))
                    ELSE 0
                END
            ), 0) FROM reservations WHERE utc_day = ?1",
            params![utc_day],
            |r| r.get(0),
        )?;
        let monthly_spend_micro_usd: i64 = conn.query_row(
            "SELECT COALESCE(SUM(
                CASE
                    WHEN status = 'SETTLED' THEN COALESCE(settled_micro_usd, 0)
                    WHEN status IN ('RESERVED', 'PENDING_APPROVAL') THEN MAX(reserved_micro_usd, COALESCE(settled_micro_usd, 0))
                    ELSE 0
                END
            ), 0) FROM reservations WHERE utc_month = ?1",
            params![utc_month],
            |r| r.get(0),
        )?;
        let pending_approvals: i64 = conn.query_row(
            "SELECT COUNT(*) FROM approval_queue WHERE status = 'PENDING'",
            [],
            |r| r.get(0),
        )?;

        Ok(SpendSummary {
            utc_day,
            utc_month,
            daily_spend_micro_usd: daily_spend_micro_usd.max(0) as u64,
            monthly_spend_micro_usd: monthly_spend_micro_usd.max(0) as u64,
            pending_approvals: pending_approvals.max(0) as u64,
            verified_chain_rows,
        })
    }

    pub fn export_csv(&self) -> Result<String, PolicyViolation> {
        let entries = self.list_entries()?;
        let mut out = String::from(
            "seq,reservation_id,event_type,agent_id,amount_micro_usd,amount_usd,status,timestamp_utc,prev_hash,entry_hash\n",
        );
        for e in entries {
            let usd = (e.amount_micro_usd as f64) / 1_000_000.0;
            out.push_str(&format!(
                "{},{},{},{},{},{:.6},{},{},{},{}\n",
                e.seq,
                e.reservation_id,
                e.event_type,
                e.agent_id,
                e.amount_micro_usd,
                usd,
                e.status,
                e.timestamp_utc,
                e.prev_hash,
                e.entry_hash
            ));
        }
        Ok(out)
    }

    pub fn export_jsonl(&self) -> Result<String, PolicyViolation> {
        let entries = self.list_entries()?;
        let mut out = String::new();
        for e in entries {
            out.push_str(&serde_json::to_string(&e)?);
            out.push('\n');
        }
        Ok(out)
    }

    pub fn export_camt053(&self) -> Result<String, PolicyViolation> {
        let entries = self.list_entries()?;
        let settled: Vec<LedgerRow> = entries
            .into_iter()
            .filter(|e| e.status == "SETTLED")
            .collect();
        let now = Utc::now().to_rfc3339();
        let msg_id = format!("SOVSPEND-{}", Uuid::new_v4());
        let total_micro: u64 = settled.iter().map(|e| e.amount_micro_usd).sum();
        let total_usd = (total_micro as f64) / 1_000_000.0;

        let mut xml = String::new();
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        xml.push_str("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.08\">\n");
        xml.push_str("  <BkToCstmrStmt>\n");
        xml.push_str("    <GrpHdr>\n");
        xml.push_str(&format!("      <MsgId>{msg_id}</MsgId>\n"));
        xml.push_str(&format!("      <CreDtTm>{now}</CreDtTm>\n"));
        xml.push_str("    </GrpHdr>\n");
        xml.push_str("    <Stmt>\n");
        xml.push_str(&format!("      <Id>STMT-{msg_id}</Id>\n"));
        xml.push_str(&format!("      <CreDtTm>{now}</CreDtTm>\n"));
        xml.push_str("      <Acct><Id><Othr><Id>SOVEREIGN-SPEND-LOCAL-LEDGER</Id></Othr></Id><Ccy>USD</Ccy></Acct>\n");
        xml.push_str(&format!(
            "      <TxsSummry><TtlNtries><NbOfNtries>{}</NbOfNtries><Sum>{:.2}</Sum></TtlNtries></TxsSummry>\n",
            settled.len(),
            total_usd
        ));

        for e in &settled {
            let amt = (e.amount_micro_usd as f64) / 1_000_000.0;
            xml.push_str("      <Ntry>\n");
            xml.push_str(&format!("        <NtryRef>{}</NtryRef>\n", e.seq));
            xml.push_str(&format!("        <Amt Ccy=\"USD\">{amt:.6}</Amt>\n"));
            xml.push_str("        <CdtDbtInd>DBIT</CdtDbtInd>\n");
            xml.push_str("        <Sts><Cd>BOOK</Cd></Sts>\n");
            xml.push_str(&format!(
                "        <BookgDt><DtTm>{}</DtTm></BookgDt>\n",
                e.timestamp_utc
            ));
            xml.push_str(&format!(
                "        <AddtlNtryInf>agent={} reservation={} sha256={}</AddtlNtryInf>\n",
                escape_xml(&e.agent_id),
                escape_xml(&e.reservation_id),
                escape_xml(&e.entry_hash)
            ));
            xml.push_str("      </Ntry>\n");
        }

        xml.push_str("    </Stmt>\n");
        xml.push_str("  </BkToCstmrStmt>\n");
        xml.push_str("</Document>\n");
        Ok(xml)
    }


    /// Persists or clears the global emergency kill-switch across daemon restarts.
    pub fn set_global_freeze(&self, frozen: bool, reason: &str) -> Result<(), PolicyViolation> {
        let mut conn = self.conn.lock().expect("ledger mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO control_state (key, value, reason, updated_at_utc)
             VALUES ('global_freeze', ?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, reason=excluded.reason, updated_at_utc=excluded.updated_at_utc",
            params![if frozen { "1" } else { "0" }, reason, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn is_global_frozen(&self) -> Result<Option<String>, PolicyViolation> {
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT value, reason FROM control_state WHERE key = 'global_freeze'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((v, reason)) if v == "1" => Some(reason),
            _ => None,
        })
    }

    /// Persists or clears a per-agent emergency freeze.
    pub fn set_agent_freeze(
        &self,
        agent_id: &str,
        frozen: bool,
        reason: &str,
    ) -> Result<(), PolicyViolation> {
        let mut conn = self.conn.lock().expect("ledger mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = format!("agent_freeze:{agent_id}");
        if frozen {
            let now = Utc::now().to_rfc3339();
            tx.execute(
                "INSERT INTO control_state (key, value, reason, updated_at_utc)
                 VALUES (?1, '1', ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value='1', reason=excluded.reason, updated_at_utc=excluded.updated_at_utc",
                params![key, reason, now],
            )?;
        } else {
            tx.execute("DELETE FROM control_state WHERE key = ?1", params![key])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn is_agent_frozen(&self, agent_id: &str) -> Result<Option<String>, PolicyViolation> {
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        let key = format!("agent_freeze:{agent_id}");
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT value, reason FROM control_state WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((v, reason)) if v == "1" => Some(reason),
            _ => None,
        })
    }

    pub fn list_frozen_agents(&self) -> Result<Vec<(String, String)>, PolicyViolation> {
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT key, reason FROM control_state WHERE key LIKE 'agent_freeze:%' AND value = '1' ORDER BY key ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let k: String = r.get(0)?;
                let reason: String = r.get(1)?;
                Ok((k.trim_start_matches("agent_freeze:").to_string(), reason))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Reclaims abandoned `RESERVED` rows older than `ttl_secs`, releasing their phantom budget hold
    /// and appending a hash-chained `RELEASED` audit event for each reaped reservation.
    pub fn reap_stale_reservations(&self, ttl_secs: u64) -> Result<u64, PolicyViolation> {
        let mut conn = self.conn.lock().expect("ledger mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cutoff = (Utc::now() - chrono::Duration::seconds(ttl_secs as i64)).to_rfc3339();
        let stale: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT reservation_id, agent_id FROM reservations
                 WHERE status = 'RESERVED' AND created_at_utc < ?1",
            )?;
            let mapped = stmt.query_map(params![cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let now = Utc::now().to_rfc3339();
        let mut count = 0u64;
        for (res_id, agent_id) in stale {
            let meta = canonical_json_string(&serde_json::json!({
                "reason": "stale_reservation_ttl_reaped",
                "ttl_secs": ttl_secs,
            }));
            tx.execute(
                "UPDATE reservations SET status = 'RELEASED', settled_micro_usd = 0, updated_at_utc = ?1, metadata_json = ?2
                 WHERE reservation_id = ?3 AND status = 'RESERVED'",
                params![now, meta, res_id],
            )?;
            Self::append_chain_row_tx(
                &tx,
                &res_id,
                "RELEASED",
                &agent_id,
                0,
                "RELEASED",
                &now,
                &meta,
            )?;
            count += 1;
        }
        tx.commit()?;
        Ok(count)
    }

    /// Flushes and truncates the SQLite WAL file cleanly during graceful shutdown.
    pub fn checkpoint_wal(&self) -> Result<(), PolicyViolation> {
        let conn = self.conn.lock().expect("ledger mutex poisoned");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_chain_row_tx(
        tx: &rusqlite::Transaction<'_>,
        reservation_id: &str,
        event_type: &str,
        agent_id: &str,
        amount_micro_usd: u64,
        status: &str,
        timestamp_utc: &str,
        metadata_canonical: &str,
    ) -> Result<(i64, String, String), PolicyViolation> {
        let prev_hash: String = tx
            .query_row(
                "SELECT entry_hash FROM ledger_entries ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let entry_hash = compute_entry_hash(
            &prev_hash,
            reservation_id,
            event_type,
            agent_id,
            amount_micro_usd,
            status,
            timestamp_utc,
            metadata_canonical,
        );

        tx.execute(
            "INSERT INTO ledger_entries
             (reservation_id, event_type, agent_id, amount_micro_usd, status, timestamp_utc, metadata_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                reservation_id,
                event_type,
                agent_id,
                amount_micro_usd as i64,
                status,
                timestamp_utc,
                metadata_canonical,
                prev_hash,
                entry_hash
            ],
        )?;

        let seq = tx.last_insert_rowid();
        Ok((seq, prev_hash, entry_hash))
    }
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
