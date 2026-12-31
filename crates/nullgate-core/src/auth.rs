use crate::routing::wildcard_match;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

fn default_true() -> bool {
    true
}

#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub api_key_sha256: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_routes: Vec<String>,
    #[serde(default)]
    pub allowed_models: Vec<String>,
    #[serde(default)]
    pub rate_limit_rpm: Option<u32>,
    #[serde(default)]
    pub max_request_bytes: Option<usize>,
    #[serde(default)]
    pub daily_budget_usd: Option<f64>,
    #[serde(default)]
    pub daily_token_limit: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default)]
    pub admin_token_env: Option<String>,
    #[serde(default)]
    pub admin_token_sha256: Option<String>,
    #[serde(default)]
    pub require_virtual_key: bool,
    #[serde(default)]
    pub tenants: Vec<TenantConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    MissingVirtualKey,
    InvalidVirtualKey,
    TenantDisabled(String),
    RouteForbidden { tenant: String, route: String },
    ModelForbidden { tenant: String, model: String },
    PayloadTooLarge { limit: usize, actual: usize },
}

impl AuthError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingVirtualKey => "missing_virtual_key",
            Self::InvalidVirtualKey => "invalid_virtual_key",
            Self::TenantDisabled(_) => "tenant_disabled",
            Self::RouteForbidden { .. } => "route_forbidden",
            Self::ModelForbidden { .. } => "model_forbidden",
            Self::PayloadTooLarge { .. } => "payload_too_large",
        }
    }

    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::MissingVirtualKey => {
                "virtual API key is required (use Authorization: Bearer ng_... or x-nullgate-api-key)".to_string()
            }
            Self::InvalidVirtualKey => "invalid NullGate virtual API key".to_string(),
            Self::TenantDisabled(id) => format!("tenant '{id}' is disabled"),
            Self::RouteForbidden { tenant, route } => {
                format!("tenant '{tenant}' is not allowed to access route '{route}'")
            }
            Self::ModelForbidden { tenant, model } => {
                format!("tenant '{tenant}' is not allowed to invoke model '{model}'")
            }
            Self::PayloadTooLarge { limit, actual } => {
                format!("request body size ({actual} bytes) exceeds tenant limit ({limit} bytes)")
            }
        }
    }
}

impl TenantConfig {
    #[must_use]
    pub fn matches_key(&self, raw_key: &str, key_sha256_lower: &str) -> bool {
        if let Some(expected_hash) = &self.api_key_sha256 {
            let expected_lower = expected_hash.trim().to_ascii_lowercase();
            if !expected_lower.is_empty()
                && constant_time_eq(expected_lower.as_bytes(), key_sha256_lower.as_bytes())
            {
                return true;
            }
        }
        if let Some(env_var) = &self.api_key_env
            && let Ok(env_secret) = std::env::var(env_var)
        {
            let trimmed = env_secret.trim();
            if !trimmed.is_empty() && constant_time_eq(trimmed.as_bytes(), raw_key.as_bytes()) {
                return true;
            }
        }
        false
    }

    pub fn authorize_request(
        &self,
        route_name: &str,
        model: Option<&str>,
        body_bytes: usize,
    ) -> Result<(), AuthError> {
        if let Some(limit) = self.max_request_bytes
            && body_bytes > limit
        {
            return Err(AuthError::PayloadTooLarge {
                limit,
                actual: body_bytes,
            });
        }
        if !self.allowed_routes.is_empty()
            && !self
                .allowed_routes
                .iter()
                .any(|pat| wildcard_match(pat, route_name))
        {
            return Err(AuthError::RouteForbidden {
                tenant: self.id.clone(),
                route: route_name.to_string(),
            });
        }
        if !self.allowed_models.is_empty() {
            match model.map(str::trim).filter(|s| !s.is_empty()) {
                Some(actual_model) => {
                    if !self.is_model_allowed(actual_model) {
                        return Err(AuthError::ModelForbidden {
                            tenant: self.id.clone(),
                            model: actual_model.to_string(),
                        });
                    }
                }
                None => {
                    return Err(AuthError::ModelForbidden {
                        tenant: self.id.clone(),
                        model: "<unspecified>".to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn is_model_allowed(&self, model: &str) -> bool {
        self.allowed_models.is_empty()
            || self
                .allowed_models
                .iter()
                .any(|pat| wildcard_match(pat, model))
    }
}

impl SecurityConfig {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(hash) = &self.admin_token_sha256
            && !is_valid_sha256_hex(hash.trim())
        {
            return Err("security.admin_token_sha256 must be a 64-character hex string".to_string());
        }

        let mut seen_ids = HashSet::new();
        for tenant in &self.tenants {
            if tenant.id.trim().is_empty() {
                return Err("security tenant id cannot be empty".to_string());
            }
            if !seen_ids.insert(tenant.id.clone()) {
                return Err(format!("duplicate security tenant id '{}'", tenant.id));
            }
            if tenant.api_key_sha256.is_none() && tenant.api_key_env.is_none() {
                return Err(format!(
                    "tenant '{}' must define api_key_sha256 or api_key_env",
                    tenant.id
                ));
            }
            if let Some(hash) = &tenant.api_key_sha256
                && !is_valid_sha256_hex(hash.trim())
            {
                return Err(format!(
                    "tenant '{}' api_key_sha256 must be a 64-character hex string",
                    tenant.id
                ));
            }
            if let Some(rpm) = tenant.rate_limit_rpm
                && rpm == 0
            {
                return Err(format!(
                    "tenant '{}' rate_limit_rpm must be greater than 0",
                    tenant.id
                ));
            }
            if let Some(budget) = tenant.daily_budget_usd
                && (!budget.is_finite() || budget <= 0.0)
            {
                return Err(format!(
                    "tenant '{}' daily_budget_usd must be finite and greater than 0",
                    tenant.id
                ));
            }
            if let Some(tok_lim) = tenant.daily_token_limit
                && tok_lim == 0
            {
                return Err(format!(
                    "tenant '{}' daily_token_limit must be greater than 0",
                    tenant.id
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn admin_auth_enabled(&self) -> bool {
        if self.admin_token_sha256.is_some() || self.admin_token_env.is_some() {
            return true;
        }
        std::env::var("NULLGATE_ADMIN_TOKEN")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    }

    #[must_use]
    pub fn verify_admin_token(&self, candidate: Option<&str>) -> bool {
        if !self.admin_auth_enabled() {
            return true;
        }
        let Some(raw) = candidate.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };

        if let Some(expected_hash) = &self.admin_token_sha256 {
            let expected_lower = expected_hash.trim().to_ascii_lowercase();
            let candidate_hash = sha256_hex(raw);
            if constant_time_eq(expected_lower.as_bytes(), candidate_hash.as_bytes()) {
                return true;
            }
        }

        if let Some(env_var) = &self.admin_token_env
            && let Ok(secret) = std::env::var(env_var)
        {
            let trimmed = secret.trim();
            if !trimmed.is_empty() && constant_time_eq(trimmed.as_bytes(), raw.as_bytes()) {
                return true;
            }
        }

        if let Ok(secret) = std::env::var("NULLGATE_ADMIN_TOKEN") {
            let trimmed = secret.trim();
            if !trimmed.is_empty() && constant_time_eq(trimmed.as_bytes(), raw.as_bytes()) {
                return true;
            }
        }

        false
    }

    pub fn authenticate_tenant(
        &self,
        candidate_key: Option<&str>,
    ) -> Result<Option<&TenantConfig>, AuthError> {
        let Some(raw) = candidate_key.map(str::trim).filter(|s| !s.is_empty()) else {
            return if self.require_virtual_key {
                Err(AuthError::MissingVirtualKey)
            } else {
                Ok(None)
            };
        };

        let key_hash = sha256_hex(raw);
        for tenant in &self.tenants {
            if tenant.matches_key(raw, &key_hash) {
                if !tenant.enabled {
                    return Err(AuthError::TenantDisabled(tenant.id.clone()));
                }
                return Ok(Some(tenant));
            }
        }

        if self.require_virtual_key || raw.starts_with("ng_") {
            Err(AuthError::InvalidVirtualKey)
        } else {
            Ok(None)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub retry_after_secs: u64,
}

pub trait RateLimitStore: Send + Sync {
    fn check_and_record(&self, tenant_id: &str, limit_rpm: u32) -> RateLimitDecision;
}

#[derive(Debug, Default)]
pub struct TenantRateLimiter {
    windows: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl TenantRateLimiter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn check_and_record(&self, tenant_id: &str, limit_rpm: u32) -> RateLimitDecision {
        self.check_and_record_at(tenant_id, limit_rpm, Instant::now())
    }

    #[must_use]
    pub fn check_and_record_at(
        &self,
        tenant_id: &str,
        limit_rpm: u32,
        now: Instant,
    ) -> RateLimitDecision {
        let window = Duration::from_secs(60);
        let mut map = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entries = map.entry(tenant_id.to_string()).or_default();

        while let Some(&oldest) = entries.front() {
            if now.duration_since(oldest) >= window {
                entries.pop_front();
            } else {
                break;
            }
        }

        let used = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        if used >= limit_rpm {
            let retry_after_secs = entries.front().map_or(1, |&oldest| {
                let elapsed = now.duration_since(oldest);
                window.saturating_sub(elapsed).as_secs().max(1)
            });
            return RateLimitDecision {
                allowed: false,
                limit: limit_rpm,
                remaining: 0,
                retry_after_secs,
            };
        }

        entries.push_back(now);
        let remaining = limit_rpm.saturating_sub(used + 1);
        RateLimitDecision {
            allowed: true,
            limit: limit_rpm,
            remaining,
            retry_after_secs: 0,
        }
    }
}

impl RateLimitStore for TenantRateLimiter {
    fn check_and_record(&self, tenant_id: &str, limit_rpm: u32) -> RateLimitDecision {
        Self::check_and_record(self, tenant_id, limit_rpm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_virtual_key_by_sha256_and_enforces_acls() {
        let raw_key = "ng_live_acme_secret_token_001";
        let security = SecurityConfig {
            admin_token_env: None,
            admin_token_sha256: Some(sha256_hex("admin_super_secret")),
            require_virtual_key: true,
            tenants: vec![TenantConfig {
                id: "acme-prod".to_string(),
                name: Some("Acme Production".to_string()),
                api_key_sha256: Some(sha256_hex(raw_key)),
                api_key_env: None,
                enabled: true,
                allowed_routes: vec!["prefix-openai".to_string(), "model-*".to_string()],
                allowed_models: vec!["gpt-5*".to_string(), "claude-*".to_string()],
                rate_limit_rpm: Some(60),
                max_request_bytes: Some(4096),
                daily_budget_usd: Some(25.0),
                daily_token_limit: Some(500_000),
            }],
        };
        assert!(security.validate().is_ok());

        assert!(security.verify_admin_token(Some("admin_super_secret")));
        assert!(!security.verify_admin_token(Some("wrong_secret")));
        assert!(!security.verify_admin_token(None));

        assert_eq!(
            security.authenticate_tenant(None),
            Err(AuthError::MissingVirtualKey)
        );
        assert_eq!(
            security.authenticate_tenant(Some("ng_live_wrong")),
            Err(AuthError::InvalidVirtualKey)
        );

        let tenant = security
            .authenticate_tenant(Some(raw_key))
            .expect("valid key")
            .expect("tenant matched");
        assert_eq!(tenant.id, "acme-prod");
        assert!(tenant.authorize_request("prefix-openai", Some("gpt-5-mini"), 512).is_ok());
        assert!(matches!(
            tenant.authorize_request("prefix-ollama", Some("gpt-5-mini"), 512),
            Err(AuthError::RouteForbidden { .. })
        ));
        assert!(matches!(
            tenant.authorize_request("prefix-openai", Some("qwen2.5"), 512),
            Err(AuthError::ModelForbidden { .. })
        ));
        assert!(matches!(
            tenant.authorize_request("prefix-openai", None, 512),
            Err(AuthError::ModelForbidden { .. })
        ));
        assert!(matches!(
            tenant.authorize_request("prefix-openai", Some("gpt-5-mini"), 8192),
            Err(AuthError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn enforces_sliding_window_rate_limit_per_tenant() {
        let limiter = TenantRateLimiter::new();
        let t0 = Instant::now();

        let d1 = limiter.check_and_record_at("tenant-a", 2, t0);
        assert!(d1.allowed);
        assert_eq!(d1.remaining, 1);

        let d2 = limiter.check_and_record_at("tenant-a", 2, t0 + Duration::from_secs(10));
        assert!(d2.allowed);
        assert_eq!(d2.remaining, 0);

        let d3 = limiter.check_and_record_at("tenant-a", 2, t0 + Duration::from_secs(20));
        assert!(!d3.allowed);
        assert!(d3.retry_after_secs >= 39);

        let d4 = limiter.check_and_record_at("tenant-a", 2, t0 + Duration::from_secs(61));
        assert!(d4.allowed);
        assert_eq!(d4.remaining, 0);
    }

    #[test]
    fn rejects_invalid_security_config() {
        let bad = SecurityConfig {
            admin_token_env: None,
            admin_token_sha256: Some("not-hex".to_string()),
            require_virtual_key: false,
            tenants: vec![],
        };
        assert!(bad.validate().is_err());
    }
}
