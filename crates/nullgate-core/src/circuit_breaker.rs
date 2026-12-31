use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const fn default_true() -> bool {
    true
}

const fn default_failure_threshold() -> u32 {
    3
}

const fn default_cooldown_secs() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: default_failure_threshold(),
            cooldown_secs: default_cooldown_secs(),
        }
    }
}

impl CircuitBreakerConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.failure_threshold == 0 {
            return Err("circuit_breaker.failure_threshold must be greater than 0".to_string());
        }
        if self.cooldown_secs == 0 {
            return Err("circuit_breaker.cooldown_secs must be greater than 0".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CircuitPhase {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitStatus {
    pub upstream: String,
    pub state: CircuitPhase,
    pub consecutive_failures: u32,
    pub total_trips: u64,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone)]
struct UpstreamCircuit {
    phase: CircuitPhase,
    consecutive_failures: u32,
    total_trips: u64,
    opened_at: Option<Instant>,
    probe_started_at: Option<Instant>,
}

impl Default for UpstreamCircuit {
    fn default() -> Self {
        Self {
            phase: CircuitPhase::Closed,
            consecutive_failures: 0,
            total_trips: 0,
            opened_at: None,
            probe_started_at: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct CircuitBreaker {
    circuits: Mutex<HashMap<String, UpstreamCircuit>>,
}

impl CircuitBreaker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn allow_request(&self, cfg: &CircuitBreakerConfig, upstream: &str) -> bool {
        self.allow_request_at(cfg, upstream, Instant::now())
    }

    #[must_use]
    pub fn allow_request_at(
        &self,
        cfg: &CircuitBreakerConfig,
        upstream: &str,
        now: Instant,
    ) -> bool {
        if !cfg.enabled {
            return true;
        }
        let cooldown = Duration::from_secs(cfg.cooldown_secs);
        let mut map = self
            .circuits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = map.get_mut(upstream) else {
            return true;
        };

        match entry.phase {
            CircuitPhase::Closed => true,
            CircuitPhase::Open => {
                if let Some(opened_at) = entry.opened_at
                    && now.duration_since(opened_at) >= cooldown
                {
                    entry.phase = CircuitPhase::HalfOpen;
                    entry.probe_started_at = Some(now);
                    return true;
                }
                false
            }
            CircuitPhase::HalfOpen => {
                if let Some(started) = entry.probe_started_at
                    && now.duration_since(started) >= cooldown
                {
                    entry.probe_started_at = Some(now);
                    return true;
                }
                false
            }
        }
    }

    pub fn record_success(&self, upstream: &str) {
        let mut map = self
            .circuits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(upstream.to_string()).or_default();
        entry.phase = CircuitPhase::Closed;
        entry.consecutive_failures = 0;
        entry.opened_at = None;
        entry.probe_started_at = None;
    }

    pub fn record_failure(&self, cfg: &CircuitBreakerConfig, upstream: &str) {
        self.record_failure_at(cfg, upstream, Instant::now());
    }

    pub fn record_failure_at(&self, cfg: &CircuitBreakerConfig, upstream: &str, now: Instant) {
        if !cfg.enabled {
            return;
        }
        let mut map = self
            .circuits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(upstream.to_string()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);

        if entry.phase == CircuitPhase::HalfOpen
            || entry.consecutive_failures >= cfg.failure_threshold
        {
            entry.phase = CircuitPhase::Open;
            entry.opened_at = Some(now);
            entry.probe_started_at = None;
            entry.total_trips = entry.total_trips.saturating_add(1);
        }
    }

    #[must_use]
    pub fn snapshot(&self, cfg: &CircuitBreakerConfig) -> Vec<CircuitStatus> {
        self.snapshot_at(cfg, Instant::now())
    }

    #[must_use]
    pub fn snapshot_at(&self, cfg: &CircuitBreakerConfig, now: Instant) -> Vec<CircuitStatus> {
        let cooldown = Duration::from_secs(cfg.cooldown_secs);
        let map = self
            .circuits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<CircuitStatus> = map
            .iter()
            .map(|(upstream, entry)| {
                let (state, retry_after_secs) = match entry.phase {
                    CircuitPhase::Closed => (CircuitPhase::Closed, 0),
                    CircuitPhase::Open => {
                        let remaining = entry.opened_at.map_or(0, |opened| {
                            cooldown.saturating_sub(now.duration_since(opened)).as_secs()
                        });
                        if remaining == 0 {
                            (CircuitPhase::HalfOpen, 0)
                        } else {
                            (CircuitPhase::Open, remaining)
                        }
                    }
                    CircuitPhase::HalfOpen => (CircuitPhase::HalfOpen, 0),
                };
                CircuitStatus {
                    upstream: upstream.clone(),
                    state,
                    consecutive_failures: entry.consecutive_failures,
                    total_trips: entry.total_trips,
                    retry_after_secs,
                }
            })
            .collect();
        out.sort_by(|a, b| a.upstream.cmp(&b.upstream));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_circuit_after_threshold_and_recovers_via_half_open_probe() {
        let cfg = CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 2,
            cooldown_secs: 30,
        };
        let cb = CircuitBreaker::new();
        let t0 = Instant::now();

        assert!(cb.allow_request_at(&cfg, "openai", t0));
        cb.record_failure_at(&cfg, "openai", t0);
        assert!(cb.allow_request_at(&cfg, "openai", t0 + Duration::from_secs(1)));

        cb.record_failure_at(&cfg, "openai", t0 + Duration::from_secs(2));
        assert!(!cb.allow_request_at(&cfg, "openai", t0 + Duration::from_secs(10)));

        assert!(cb.allow_request_at(&cfg, "openai", t0 + Duration::from_secs(33)));
        assert!(!cb.allow_request_at(&cfg, "openai", t0 + Duration::from_secs(34)));

        cb.record_success("openai");
        assert!(cb.allow_request_at(&cfg, "openai", t0 + Duration::from_secs(35)));

        let snap = cb.snapshot_at(&cfg, t0 + Duration::from_secs(35));
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].state, CircuitPhase::Closed);
        assert_eq!(snap[0].total_trips, 1);
    }

    #[test]
    fn reopens_circuit_when_half_open_probe_fails() {
        let cfg = CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 1,
            cooldown_secs: 15,
        };
        let cb = CircuitBreaker::new();
        let t0 = Instant::now();

        cb.record_failure_at(&cfg, "gemini", t0);
        assert!(!cb.allow_request_at(&cfg, "gemini", t0 + Duration::from_secs(5)));

        assert!(cb.allow_request_at(&cfg, "gemini", t0 + Duration::from_secs(16)));
        cb.record_failure_at(&cfg, "gemini", t0 + Duration::from_secs(17));
        assert!(!cb.allow_request_at(&cfg, "gemini", t0 + Duration::from_secs(20)));

        let snap = cb.snapshot_at(&cfg, t0 + Duration::from_secs(20));
        assert_eq!(snap[0].state, CircuitPhase::Open);
        assert_eq!(snap[0].total_trips, 2);
    }

    #[test]
    fn rejects_invalid_circuit_breaker_config() {
        let bad = CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 0,
            cooldown_secs: 10,
        };
        assert!(bad.validate().is_err());
    }
}
