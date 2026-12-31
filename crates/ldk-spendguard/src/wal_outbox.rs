use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::macaroon_caveat::compute_max_fee_msat;
use crate::proto::{PaymentEvent, PaymentEventKind};

#[derive(Debug, Error)]
pub enum WalError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("budget exceeded: active ({active_msat} msat) + requested ({requested_msat} msat) > cap ({cap_msat} msat)")]
    BudgetExceeded {
        active_msat: u64,
        requested_msat: u64,
        cap_msat: u64,
    },
    #[error("velocity limit exceeded: {count_last_hour} payments in last 60m >= max {max_per_hour}")]
    VelocityExceeded {
        count_last_hour: u64,
        max_per_hour: u64,
    },
    #[error("caveat replay detected: caveat_id '{caveat_id}' was already consumed")]
    CaveatReplayed { caveat_id: String },
    #[error("idempotency key {idempotency_key} is already in state {state:?}; refusing duplicate payment dispatch")]
    DuplicateInFlightOrSettled {
        idempotency_key: String,
        state: PaymentState,
    },
    #[error("payment {payment_id} not found in WAL outbox")]
    PaymentNotFound { payment_id: String },
    #[error("invalid state transition for payment {payment_id}: {from:?} -> {to:?}")]
    InvalidTransition {
        payment_id: String,
        from: PaymentState,
        to: PaymentState,
    },
    #[error("arithmetic overflow: {0}")]
    Overflow(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaymentState {
    Reserved,
    Paying,
    Settled,
    FailedAuto,
}

impl PaymentState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reserved => "RESERVED",
            Self::Paying => "PAYING",
            Self::Settled => "SETTLED",
            Self::FailedAuto => "FAILED_AUTO",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "RESERVED" => Self::Reserved,
            "PAYING" => Self::Paying,
            "SETTLED" => Self::Settled,
            "FAILED_AUTO" => Self::FailedAuto,
            _ => Self::FailedAuto,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub payment_id: String,
    pub idempotency_key: String,
    pub destination_pubkey: String,
    pub amount_msat: u64,
    pub max_fee_msat: u64,
    pub reserved_msat: u64,
    pub settled_msat: Option<u64>,
    pub fee_paid_msat: Option<u64>,
    pub state: PaymentState,
    pub failure_reason: Option<String>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayerProofRecord {
    pub payment_id: String,
    pub payer_proof: Vec<u8>,
    pub sha256_digest: String,
    pub persisted_at_unix: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconciliationReport {
    pub events_processed: u64,
    pub events_skipped_duplicate: u64,
    pub settled_count: u64,
    pub failed_count: u64,
    pub payer_proofs_persisted: u64,
    pub new_cursor_sequence: u64,
}

/// Durable SQLite WAL payment outbox implementing `RESERVED -> PAYING -> SETTLED | FAILED_AUTO`,
/// single-use caveat replay protection, hourly velocity smurfing protection,
/// `SubscribeEvents` sequence reconciliation (`ldk-server#245`), and immediate BOLT12 payer proof persistence.
#[derive(Clone)]
pub struct WalOutbox {
    conn: Arc<Mutex<Connection>>,
}

impl WalOutbox {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, WalError> {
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
                let perms = std::fs::Permissions::from_mode(0o600);
                std::fs::set_permissions(path_ref, perms)?;
            }
        }

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS outbox_payments (
                 payment_id TEXT PRIMARY KEY,
                 idempotency_key TEXT UNIQUE NOT NULL,
                 destination_pubkey TEXT NOT NULL,
                 amount_msat INTEGER NOT NULL,
                 max_fee_msat INTEGER NOT NULL,
                 reserved_msat INTEGER NOT NULL,
                 settled_msat INTEGER,
                 fee_paid_msat INTEGER,
                 state TEXT NOT NULL,
                 failure_reason TEXT,
                 created_at_unix INTEGER NOT NULL,
                 updated_at_unix INTEGER NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_outbox_created ON outbox_payments(created_at_unix, state);

             CREATE TABLE IF NOT EXISTS event_cursor (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 last_sequence INTEGER NOT NULL
             );
             INSERT OR IGNORE INTO event_cursor (id, last_sequence) VALUES (1, 0);

             CREATE TABLE IF NOT EXISTS bolt12_payer_proofs (
                 payment_id TEXT PRIMARY KEY,
                 payer_proof BLOB NOT NULL,
                 sha256_digest TEXT NOT NULL,
                 persisted_at_unix INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS used_caveats (
                 caveat_id TEXT PRIMARY KEY,
                 consumed_at_unix INTEGER NOT NULL,
                 expires_at_unix INTEGER NOT NULL
             );",
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Atomically marks a `caveat_id` as consumed inside `BEGIN IMMEDIATE`, guaranteeing
    /// strict single-use anti-replay across process restarts.
    pub fn consume_caveat_id(
        &self,
        caveat_id: &str,
        expires_at_unix: i64,
    ) -> Result<(), WalError> {
        let mut conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = Utc::now().timestamp();
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO used_caveats (caveat_id, consumed_at_unix, expires_at_unix)
             VALUES (?1, ?2, ?3)",
            params![caveat_id, now, expires_at_unix],
        )?;
        if inserted == 0 {
            return Err(WalError::CaveatReplayed {
                caveat_id: caveat_id.to_string(),
            });
        }
        // Prune expired replay records older than 1 hour past expiry
        tx.execute(
            "DELETE FROM used_caveats WHERE expires_at_unix < ?1",
            params![now - 3600],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically reserves budget in `BEGIN IMMEDIATE` before any payment is dispatched.
    pub fn reserve_payment(
        &self,
        idempotency_key: &str,
        destination_pubkey: &str,
        amount_msat: u64,
        max_routing_fee_ppm: u64,
        budget_cap_msat: u64,
    ) -> Result<OutboxEntry, WalError> {
        self.reserve_payment_with_velocity(
            idempotency_key,
            destination_pubkey,
            amount_msat,
            max_routing_fee_ppm,
            budget_cap_msat,
            None,
        )
    }

    /// Atomically enforces both total budget cap and optional hourly payment velocity cap
    /// (anti-smurfing protection) inside `BEGIN IMMEDIATE`.
    pub fn reserve_payment_with_velocity(
        &self,
        idempotency_key: &str,
        destination_pubkey: &str,
        amount_msat: u64,
        max_routing_fee_ppm: u64,
        budget_cap_msat: u64,
        max_payments_per_hour: Option<u64>,
    ) -> Result<OutboxEntry, WalError> {
        let max_fee_msat = compute_max_fee_msat(amount_msat, max_routing_fee_ppm)
            .map_err(|e| WalError::Overflow(e.to_string()))?;
        let reserved_msat = amount_msat
            .checked_add(max_fee_msat)
            .ok_or_else(|| WalError::Overflow("amount_msat + max_fee_msat".to_string()))?;

        let mut conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        if let Some(existing) = Self::get_by_idempotency_tx(&tx, idempotency_key)? {
            match existing.state {
                PaymentState::Paying | PaymentState::Settled | PaymentState::FailedAuto => {
                    return Err(WalError::DuplicateInFlightOrSettled {
                        idempotency_key: idempotency_key.to_string(),
                        state: existing.state,
                    });
                }
                PaymentState::Reserved => {
                    tx.commit()?;
                    return Ok(existing);
                }
            }
        }

        let now = Utc::now().timestamp();

        if let Some(max_per_hr) = max_payments_per_hour {
            let cutoff = now - 3600;
            let count_hr: i64 = tx.query_row(
                "SELECT COUNT(*) FROM outbox_payments
                 WHERE created_at_unix >= ?1 AND state IN ('RESERVED', 'PAYING', 'SETTLED')",
                params![cutoff],
                |row| row.get(0),
            )?;
            let count_u64 = count_hr.max(0) as u64;
            if count_u64 >= max_per_hr {
                return Err(WalError::VelocityExceeded {
                    count_last_hour: count_u64,
                    max_per_hour: max_per_hr,
                });
            }
        }

        let active_msat: i64 = tx.query_row(
            "SELECT COALESCE(SUM(
                CASE
                    WHEN state = 'SETTLED' THEN COALESCE(settled_msat, 0) + COALESCE(fee_paid_msat, 0)
                    WHEN state IN ('RESERVED', 'PAYING') THEN reserved_msat
                    ELSE 0
                END
            ), 0) FROM outbox_payments",
            [],
            |row| row.get(0),
        )?;
        let active_u64 = active_msat.max(0) as u64;
        let projected = active_u64
            .checked_add(reserved_msat)
            .ok_or_else(|| WalError::Overflow("active + reserved".to_string()))?;
        if projected > budget_cap_msat {
            return Err(WalError::BudgetExceeded {
                active_msat: active_u64,
                requested_msat: reserved_msat,
                cap_msat: budget_cap_msat,
            });
        }

        let payment_id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO outbox_payments
             (payment_id, idempotency_key, destination_pubkey, amount_msat, max_fee_msat,
              reserved_msat, settled_msat, fee_paid_msat, state, failure_reason, created_at_unix, updated_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, 'RESERVED', NULL, ?7, ?7)",
            params![
                payment_id,
                idempotency_key,
                destination_pubkey,
                amount_msat as i64,
                max_fee_msat as i64,
                reserved_msat as i64,
                now,
            ],
        )?;
        tx.commit()?;

        Ok(OutboxEntry {
            payment_id,
            idempotency_key: idempotency_key.to_string(),
            destination_pubkey: destination_pubkey.to_string(),
            amount_msat,
            max_fee_msat,
            reserved_msat,
            settled_msat: None,
            fee_paid_msat: None,
            state: PaymentState::Reserved,
            failure_reason: None,
            created_at_unix: now,
            updated_at_unix: now,
        })
    }

    pub fn mark_paying(&self, payment_id: &str) -> Result<OutboxEntry, WalError> {
        let mut conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut entry = Self::get_by_id_tx(&tx, payment_id)?
            .ok_or_else(|| WalError::PaymentNotFound {
                payment_id: payment_id.to_string(),
            })?;

        if entry.state != PaymentState::Reserved {
            return Err(WalError::InvalidTransition {
                payment_id: payment_id.to_string(),
                from: entry.state,
                to: PaymentState::Paying,
            });
        }

        let now = Utc::now().timestamp();
        tx.execute(
            "UPDATE outbox_payments SET state = 'PAYING', updated_at_unix = ?1 WHERE payment_id = ?2",
            params![now, payment_id],
        )?;
        tx.commit()?;

        entry.state = PaymentState::Paying;
        entry.updated_at_unix = now;
        Ok(entry)
    }

    pub fn mark_settled(
        &self,
        payment_id: &str,
        settled_msat: u64,
        fee_paid_msat: u64,
    ) -> Result<OutboxEntry, WalError> {
        let mut conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut entry = Self::get_by_id_tx(&tx, payment_id)?
            .ok_or_else(|| WalError::PaymentNotFound {
                payment_id: payment_id.to_string(),
            })?;

        if entry.state == PaymentState::Settled {
            tx.commit()?;
            return Ok(entry);
        }
        if entry.state != PaymentState::Paying && entry.state != PaymentState::Reserved {
            return Err(WalError::InvalidTransition {
                payment_id: payment_id.to_string(),
                from: entry.state,
                to: PaymentState::Settled,
            });
        }

        let now = Utc::now().timestamp();
        tx.execute(
            "UPDATE outbox_payments
             SET state = 'SETTLED', settled_msat = ?1, fee_paid_msat = ?2, updated_at_unix = ?3
             WHERE payment_id = ?4",
            params![settled_msat as i64, fee_paid_msat as i64, now, payment_id],
        )?;
        tx.commit()?;

        entry.state = PaymentState::Settled;
        entry.settled_msat = Some(settled_msat);
        entry.fee_paid_msat = Some(fee_paid_msat);
        entry.updated_at_unix = now;
        Ok(entry)
    }

    pub fn mark_failed_auto(
        &self,
        payment_id: &str,
        reason: &str,
    ) -> Result<OutboxEntry, WalError> {
        let mut conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut entry = Self::get_by_id_tx(&tx, payment_id)?
            .ok_or_else(|| WalError::PaymentNotFound {
                payment_id: payment_id.to_string(),
            })?;

        if entry.state == PaymentState::FailedAuto {
            tx.commit()?;
            return Ok(entry);
        }
        if entry.state == PaymentState::Settled {
            return Err(WalError::InvalidTransition {
                payment_id: payment_id.to_string(),
                from: entry.state,
                to: PaymentState::FailedAuto,
            });
        }

        let now = Utc::now().timestamp();
        tx.execute(
            "UPDATE outbox_payments
             SET state = 'FAILED_AUTO', failure_reason = ?1, updated_at_unix = ?2
             WHERE payment_id = ?3",
            params![reason, now, payment_id],
        )?;
        tx.commit()?;

        entry.state = PaymentState::FailedAuto;
        entry.failure_reason = Some(reason.to_string());
        entry.updated_at_unix = now;
        Ok(entry)
    }

    pub fn persist_bolt12_payer_proof(
        &self,
        payment_id: &str,
        payer_proof: &[u8],
    ) -> Result<PayerProofRecord, WalError> {
        let mut conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let record = Self::persist_proof_tx(&tx, payment_id, payer_proof)?;
        tx.commit()?;
        Ok(record)
    }

    fn persist_proof_tx(
        tx: &rusqlite::Transaction<'_>,
        payment_id: &str,
        payer_proof: &[u8],
    ) -> Result<PayerProofRecord, WalError> {
        let digest = hex::encode(Sha256::digest(payer_proof));
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT OR REPLACE INTO bolt12_payer_proofs
             (payment_id, payer_proof, sha256_digest, persisted_at_unix)
             VALUES (?1, ?2, ?3, ?4)",
            params![payment_id, payer_proof, digest, now],
        )?;
        Ok(PayerProofRecord {
            payment_id: payment_id.to_string(),
            payer_proof: payer_proof.to_vec(),
            sha256_digest: digest,
            persisted_at_unix: now,
        })
    }

    pub fn get_bolt12_payer_proof(
        &self,
        payment_id: &str,
    ) -> Result<Option<PayerProofRecord>, WalError> {
        let conn = self.conn.lock().expect("wal outbox mutex poisoned");
        conn.query_row(
            "SELECT payment_id, payer_proof, sha256_digest, persisted_at_unix
             FROM bolt12_payer_proofs WHERE payment_id = ?1",
            params![payment_id],
            |row| {
                Ok(PayerProofRecord {
                    payment_id: row.get(0)?,
                    payer_proof: row.get(1)?,
                    sha256_digest: row.get(2)?,
                    persisted_at_unix: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(WalError::from)
    }

    pub fn last_event_sequence(&self) -> Result<u64, WalError> {
        let conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let seq: i64 = conn.query_row(
            "SELECT last_sequence FROM event_cursor WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        Ok(seq.max(0) as u64)
    }

    pub fn reconcile_events(
        &self,
        events: &[PaymentEvent],
    ) -> Result<ReconciliationReport, WalError> {
        let mut conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let mut cursor: u64 = tx
            .query_row(
                "SELECT last_sequence FROM event_cursor WHERE id = 1",
                [],
                |row| row.get::<_, i64>(0),
            )?
            .max(0) as u64;

        let mut sorted: Vec<&PaymentEvent> = events.iter().collect();
        sorted.sort_by_key(|e| e.sequence);

        let mut report = ReconciliationReport {
            new_cursor_sequence: cursor,
            ..Default::default()
        };

        for ev in sorted {
            if ev.sequence <= cursor {
                report.events_skipped_duplicate += 1;
                continue;
            }

            let target_id = if !ev.payment_id.is_empty() {
                Some(ev.payment_id.clone())
            } else if !ev.idempotency_key.is_empty() {
                Self::get_by_idempotency_tx(&tx, &ev.idempotency_key)?.map(|e| e.payment_id)
            } else {
                None
            };

            let now = Utc::now().timestamp();
            let kind = PaymentEventKind::try_from(ev.kind).unwrap_or(PaymentEventKind::Unspecified);

            if let Some(pid) = target_id {
                if !ev.payer_proof.is_empty() {
                    Self::persist_proof_tx(&tx, &pid, &ev.payer_proof)?;
                    report.payer_proofs_persisted += 1;
                }

                match kind {
                    PaymentEventKind::Settled => {
                        let updated = tx.execute(
                            "UPDATE outbox_payments
                             SET state = 'SETTLED', settled_msat = ?1, fee_paid_msat = ?2, updated_at_unix = ?3
                             WHERE payment_id = ?4 AND state IN ('RESERVED', 'PAYING')",
                            params![ev.settled_msat as i64, ev.fee_paid_msat as i64, now, pid],
                        )?;
                        if updated > 0 {
                            report.settled_count += 1;
                        }
                    }
                    PaymentEventKind::Failed => {
                        let updated = tx.execute(
                            "UPDATE outbox_payments
                             SET state = 'FAILED_AUTO', failure_reason = ?1, updated_at_unix = ?2
                             WHERE payment_id = ?3 AND state IN ('RESERVED', 'PAYING')",
                            params![ev.failure_reason, now, pid],
                        )?;
                        if updated > 0 {
                            report.failed_count += 1;
                        }
                    }
                    PaymentEventKind::PayerProofReady | PaymentEventKind::Unspecified => {}
                }
            }

            cursor = ev.sequence;
            report.events_processed += 1;
        }

        tx.execute(
            "UPDATE event_cursor SET last_sequence = ?1 WHERE id = 1",
            params![cursor as i64],
        )?;
        tx.commit()?;

        report.new_cursor_sequence = cursor;
        Ok(report)
    }

    pub fn get_payment(&self, payment_id: &str) -> Result<Option<OutboxEntry>, WalError> {
        let conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let tx = conn.unchecked_transaction()?;
        Self::get_by_id_tx(&tx, payment_id)
    }

    pub fn list_in_flight_paying(&self) -> Result<Vec<OutboxEntry>, WalError> {
        let conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT payment_id, idempotency_key, destination_pubkey, amount_msat, max_fee_msat,
                    reserved_msat, settled_msat, fee_paid_msat, state, failure_reason,
                    created_at_unix, updated_at_unix
             FROM outbox_payments WHERE state = 'PAYING' ORDER BY created_at_unix ASC",
        )?;
        let rows = stmt.query_map([], Self::map_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn total_active_spend_msat(&self) -> Result<u64, WalError> {
        let conn = self.conn.lock().expect("wal outbox mutex poisoned");
        let active: i64 = conn.query_row(
            "SELECT COALESCE(SUM(
                CASE
                    WHEN state = 'SETTLED' THEN COALESCE(settled_msat, 0) + COALESCE(fee_paid_msat, 0)
                    WHEN state IN ('RESERVED', 'PAYING') THEN reserved_msat
                    ELSE 0
                END
            ), 0) FROM outbox_payments",
            [],
            |row| row.get(0),
        )?;
        Ok(active.max(0) as u64)
    }

    fn get_by_id_tx(
        tx: &rusqlite::Transaction<'_>,
        payment_id: &str,
    ) -> Result<Option<OutboxEntry>, WalError> {
        tx.query_row(
            "SELECT payment_id, idempotency_key, destination_pubkey, amount_msat, max_fee_msat,
                    reserved_msat, settled_msat, fee_paid_msat, state, failure_reason,
                    created_at_unix, updated_at_unix
             FROM outbox_payments WHERE payment_id = ?1",
            params![payment_id],
            Self::map_row,
        )
        .optional()
        .map_err(WalError::from)
    }

    fn get_by_idempotency_tx(
        tx: &rusqlite::Transaction<'_>,
        idempotency_key: &str,
    ) -> Result<Option<OutboxEntry>, WalError> {
        tx.query_row(
            "SELECT payment_id, idempotency_key, destination_pubkey, amount_msat, max_fee_msat,
                    reserved_msat, settled_msat, fee_paid_msat, state, failure_reason,
                    created_at_unix, updated_at_unix
             FROM outbox_payments WHERE idempotency_key = ?1",
            params![idempotency_key],
            Self::map_row,
        )
        .optional()
        .map_err(WalError::from)
    }

    fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxEntry> {
        let state_str: String = row.get(8)?;
        Ok(OutboxEntry {
            payment_id: row.get(0)?,
            idempotency_key: row.get(1)?,
            destination_pubkey: row.get(2)?,
            amount_msat: row.get::<_, i64>(3)?.max(0) as u64,
            max_fee_msat: row.get::<_, i64>(4)?.max(0) as u64,
            reserved_msat: row.get::<_, i64>(5)?.max(0) as u64,
            settled_msat: row.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as u64),
            fee_paid_msat: row.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
            state: PaymentState::parse(&state_str),
            failure_reason: row.get(9)?,
            created_at_unix: row.get(10)?,
            updated_at_unix: row.get(11)?,
        })
    }

    /// Flushes and truncates the SQLite WAL cleanly during graceful shutdown.
    pub fn checkpoint_wal(&self) -> Result<(), WalError> {
        let conn = self.conn.lock().expect("wal outbox mutex poisoned");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }
}
