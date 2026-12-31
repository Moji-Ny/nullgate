use crate::{Severity, Verdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const fn default_true() -> bool {
    true
}

const fn default_webhook_timeout_ms() -> u64 {
    3000
}

const fn default_min_severity() -> Severity {
    Severity::High
}

fn default_verdicts() -> Vec<Verdict> {
    vec![Verdict::Block]
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[must_use]
pub fn hmac_sha256_hex(secret: &[u8], payload: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(payload);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    bytes_to_hex(&outer.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditHashInput<'a> {
    pub ts_unix: i64,
    pub stage: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub provider: &'a str,
    pub model: &'a str,
    pub tenant_id: &'a str,
    pub verdict: &'a str,
    pub escalated: &'a str,
    pub risk_score_bps: i64,
    pub latency_us: i64,
    pub rule_ids_json: &'a str,
    pub total_tokens: i64,
    pub cost_microusd: i64,
}

#[must_use]
pub fn to_risk_bps(risk_score: f64) -> i64 {
    if !risk_score.is_finite() {
        return 0;
    }
    (risk_score.clamp(0.0, 1.0) * 10_000.0).round() as i64
}

#[must_use]
pub fn to_cost_microusd(cost_usd: f64) -> i64 {
    if !cost_usd.is_finite() || cost_usd <= 0.0 {
        return 0;
    }
    (cost_usd * 1_000_000.0).round() as i64
}

#[must_use]
pub fn compute_chain_hash(prev_hash: &str, input: &AuditHashInput<'_>) -> String {
    let mut hasher = Sha256::new();
    let canonical = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        prev_hash,
        input.ts_unix,
        input.stage,
        input.method,
        input.path,
        input.provider,
        input.model,
        input.tenant_id,
        input.verdict,
        input.escalated,
        input.risk_score_bps,
        input.latency_us,
        input.rule_ids_json,
        input.total_tokens,
        input.cost_microusd,
    );
    hasher.update(canonical.as_bytes());
    bytes_to_hex(&hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    #[serde(default = "default_verdicts")]
    pub on_verdicts: Vec<Verdict>,
    #[serde(default = "default_webhook_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl WebhookConfig {
    #[must_use]
    pub fn should_trigger(&self, verdict: Verdict, max_severity: Option<Severity>) -> bool {
        if !self.enabled {
            return false;
        }
        if !self.on_verdicts.is_empty() && !self.on_verdicts.contains(&verdict) {
            return false;
        }
        if let Some(sev) = max_severity
            && sev < self.min_severity
        {
            return false;
        }
        true
    }

    #[must_use]
    pub fn sign_payload(&self, body: &[u8]) -> Option<String> {
        let env_var = self.secret_env.as_ref()?;
        let secret = std::env::var(env_var).ok()?;
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(format!("sha256={}", hmac_sha256_hex(trimmed.as_bytes(), body)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceConfig {
    #[serde(default = "default_true")]
    pub hash_chain_enabled: bool,
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
}

impl Default for ComplianceConfig {
    fn default() -> Self {
        Self {
            hash_chain_enabled: true,
            webhooks: Vec::new(),
        }
    }
}

impl ComplianceConfig {
    pub fn validate(&self) -> Result<(), String> {
        for wh in &self.webhooks {
            if wh.name.trim().is_empty() {
                return Err("compliance webhook name cannot be empty".to_string());
            }
            let url = wh.url.trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err(format!(
                    "compliance webhook '{}' url must start with http:// or https://",
                    wh.name
                ));
            }
            if wh.timeout_ms == 0 {
                return Err(format!(
                    "compliance webhook '{}' timeout_ms must be greater than 0",
                    wh.name
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc4231_hmac_sha256_test_vector() {
        let sig = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            sig,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn builds_tamper_evident_audit_hash_chain() {
        let ev1 = AuditHashInput {
            ts_unix: 1_798_600_000,
            stage: "ingress",
            method: "POST",
            path: "/v1/chat/completions",
            provider: "openai",
            model: "gpt-5-mini",
            tenant_id: "acme",
            verdict: "BLOCK",
            escalated: "false",
            risk_score_bps: to_risk_bps(0.92),
            latency_us: 45,
            rule_ids_json: "[\"NG-CORE-001\"]",
            total_tokens: 18,
            cost_microusd: to_cost_microusd(0.000_012),
        };
        let h1 = compute_chain_hash(GENESIS_HASH, &ev1);
        assert_eq!(h1.len(), 64);

        let mut tampered = ev1.clone();
        tampered.verdict = "ALLOW";
        let h1_tampered = compute_chain_hash(GENESIS_HASH, &tampered);
        assert_ne!(h1, h1_tampered);

        let h2 = compute_chain_hash(&h1, &ev1);
        assert_ne!(h2, h1);
    }

    #[test]
    fn evaluates_webhook_filters_and_validation() {
        let wh = WebhookConfig {
            name: "soc-siem".to_string(),
            url: "https://siem.example.com/events".to_string(),
            secret_env: None,
            min_severity: Severity::High,
            on_verdicts: vec![Verdict::Block],
            timeout_ms: 2500,
            enabled: true,
        };
        assert!(wh.should_trigger(Verdict::Block, Some(Severity::Critical)));
        assert!(!wh.should_trigger(Verdict::Block, Some(Severity::Low)));
        assert!(!wh.should_trigger(Verdict::Allow, Some(Severity::Critical)));

        let cfg = ComplianceConfig {
            hash_chain_enabled: true,
            webhooks: vec![wh],
        };
        assert!(cfg.validate().is_ok());
    }
}
