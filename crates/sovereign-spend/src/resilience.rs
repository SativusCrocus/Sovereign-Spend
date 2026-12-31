use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Sliding-window per-agent request rate limiter (requests per minute).
#[derive(Debug, Default)]
pub struct AgentRateLimiter {
    windows: HashMap<String, VecDeque<Instant>>,
}

impl AgentRateLimiter {
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if the agent exceeded its RPM limit.
    pub fn check_and_record(&mut self, agent_id: &str, max_rpm: u32) -> Result<(), u64> {
        if max_rpm == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        let q = self.windows.entry(agent_id.to_string()).or_default();
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() as u32 >= max_rpm {
            let oldest = q.front().copied().unwrap_or(now);
            let elapsed = now.saturating_duration_since(oldest);
            let retry_after = 60u64.saturating_sub(elapsed.as_secs()).max(1);
            return Err(retry_after);
        }
        q.push_back(now);
        Ok(())
    }
}

/// Upstream circuit breaker (Closed -> Open after consecutive failures -> Half-Open after cooldown).
#[derive(Debug)]
struct BreakerEntry {
    consecutive_failures: u32,
    opened_at: Option<Instant>,
}

#[derive(Debug)]
pub struct UpstreamCircuitBreaker {
    failure_threshold: u32,
    cooldown: Duration,
    entries: HashMap<String, BreakerEntry>,
}

impl Default for UpstreamCircuitBreaker {
    fn default() -> Self {
        Self::new(3, Duration::from_secs(30))
    }
}

impl UpstreamCircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            cooldown,
            entries: HashMap::new(),
        }
    }

    /// Returns `true` if the circuit is currently Open (caller should fail over or reject).
    pub fn is_open(&mut self, upstream_key: &str) -> bool {
        let Some(entry) = self.entries.get_mut(upstream_key) else {
            return false;
        };
        if let Some(opened) = entry.opened_at {
            if opened.elapsed() >= self.cooldown {
                // Transition to Half-Open: allow a probe request
                entry.opened_at = None;
                entry.consecutive_failures = self.failure_threshold.saturating_sub(1);
                return false;
            }
            return true;
        }
        false
    }

    pub fn record_success(&mut self, upstream_key: &str) {
        if let Some(entry) = self.entries.get_mut(upstream_key) {
            entry.consecutive_failures = 0;
            entry.opened_at = None;
        }
    }

    /// Records an upstream 5xx / transport failure. Returns `true` if this failure tripped the breaker Open.
    pub fn record_failure(&mut self, upstream_key: &str) -> bool {
        let entry = self
            .entries
            .entry(upstream_key.to_string())
            .or_insert(BreakerEntry {
                consecutive_failures: 0,
                opened_at: None,
            });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= self.failure_threshold {
            entry.opened_at = Some(Instant::now());
            return true;
        }
        false
    }
}
