use crate::routing::wildcard_match;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub estimated: bool,
}

impl TokenUsage {
    #[must_use]
    pub const fn new(prompt_tokens: u64, completion_tokens: u64, estimated: bool) -> Self {
        Self {
            prompt_tokens,
            completion_tokens,
            total_tokens: prompt_tokens.saturating_add(completion_tokens),
            estimated,
        }
    }
}

#[must_use]
pub fn estimate_tokens_from_text(text: &str) -> u64 {
    let chars = text.chars().count() as u64;
    if chars == 0 { 0 } else { chars.div_ceil(4) }
}

#[must_use]
pub fn extract_token_usage(value: &Value) -> Option<TokenUsage> {
    if let Some(usage) = value.get("usage") {
        let prompt = usage
            .get("prompt_tokens")
            .or_else(|| usage.get("input_tokens"))
            .or_else(|| usage.get("inputTokens"))
            .and_then(Value::as_u64);
        let completion = usage
            .get("completion_tokens")
            .or_else(|| usage.get("output_tokens"))
            .or_else(|| usage.get("outputTokens"))
            .and_then(Value::as_u64);
        let total = usage
            .get("total_tokens")
            .or_else(|| usage.get("totalTokens"))
            .and_then(Value::as_u64);

        if prompt.is_some() || completion.is_some() || total.is_some() {
            let p = prompt.unwrap_or(0);
            let c = completion.unwrap_or(0);
            let t = total.unwrap_or_else(|| p.saturating_add(c));
            return Some(TokenUsage {
                prompt_tokens: p,
                completion_tokens: c,
                total_tokens: t,
                estimated: false,
            });
        }

        if let Some(tokens) = usage.get("tokens") {
            let p = tokens
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let c = tokens
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if p > 0 || c > 0 {
                return Some(TokenUsage::new(p, c, false));
            }
        }
    }

    if let Some(meta) = value.get("usageMetadata") {
        let p = meta
            .get("promptTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let c = meta
            .get("candidatesTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let t = meta
            .get("totalTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| p.saturating_add(c));
        if p > 0 || c > 0 || t > 0 {
            return Some(TokenUsage {
                prompt_tokens: p,
                completion_tokens: c,
                total_tokens: t,
                estimated: false,
            });
        }
    }

    let ollama_prompt = value.get("prompt_eval_count").and_then(Value::as_u64);
    let ollama_eval = value.get("eval_count").and_then(Value::as_u64);
    if ollama_prompt.is_some() || ollama_eval.is_some() {
        return Some(TokenUsage::new(
            ollama_prompt.unwrap_or(0),
            ollama_eval.unwrap_or(0),
            false,
        ));
    }

    None
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelPrice {
    pub model_glob: String,
    pub input_per_1m_usd: f64,
    pub output_per_1m_usd: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FinOpsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub model_prices: Vec<ModelPrice>,
}

impl Default for FinOpsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            model_prices: Vec::new(),
        }
    }
}

fn default_model_price(model: &str) -> (f64, f64) {
    let m = model.to_ascii_lowercase();
    if m.contains("qwen")
        || m.contains("llama")
        || m.contains("mistral")
        || m.contains("deepseek-r1:local")
        || m.contains("ollama")
    {
        return (0.0, 0.0);
    }
    if m.contains("gpt-5-mini") || m.contains("gpt-4o-mini") {
        return (0.25, 2.00);
    }
    if m.contains("gpt-5") || m.contains("gpt-4o") {
        return (2.50, 10.00);
    }
    if m.contains("claude") && m.contains("haiku") {
        return (0.80, 4.00);
    }
    if m.contains("claude") && m.contains("opus") {
        return (15.00, 75.00);
    }
    if m.contains("claude") {
        return (3.00, 15.00);
    }
    if m.contains("gemini") && m.contains("flash") {
        return (0.15, 0.60);
    }
    if m.contains("gemini") {
        return (1.25, 10.00);
    }
    if m.contains("command-r") || m.contains("cohere") {
        return (0.50, 1.50);
    }
    (0.50, 1.50)
}

impl FinOpsConfig {
    pub fn validate(&self) -> Result<(), String> {
        for p in &self.model_prices {
            if p.model_glob.trim().is_empty() {
                return Err("finops model_glob cannot be empty".to_string());
            }
            if !p.input_per_1m_usd.is_finite()
                || p.input_per_1m_usd < 0.0
                || !p.output_per_1m_usd.is_finite()
                || p.output_per_1m_usd < 0.0
            {
                return Err(format!(
                    "finops pricing for '{}' must be finite and non-negative",
                    p.model_glob
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn resolve_rates(&self, model: Option<&str>) -> (f64, f64) {
        let Some(model_name) = model.map(str::trim).filter(|s| !s.is_empty()) else {
            return (0.0, 0.0);
        };
        for custom in &self.model_prices {
            if wildcard_match(&custom.model_glob, model_name) {
                return (custom.input_per_1m_usd, custom.output_per_1m_usd);
            }
        }
        default_model_price(model_name)
    }

    #[must_use]
    pub fn estimate_cost_usd(&self, model: Option<&str>, usage: &TokenUsage) -> f64 {
        if !self.enabled || usage.total_tokens == 0 {
            return 0.0;
        }
        let (in_rate, out_rate) = self.resolve_rates(model);
        let in_cost = (usage.prompt_tokens as f64 / 1_000_000.0) * in_rate;
        let out_cost = (usage.completion_tokens as f64 / 1_000_000.0) * out_rate;
        in_cost + out_cost
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BudgetDecision {
    pub allowed: bool,
    pub spent_usd: f64,
    pub limit_usd: Option<f64>,
    pub used_tokens: u64,
    pub limit_tokens: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantSpendSnapshot {
    pub tenant_id: String,
    pub day_bucket: u64,
    pub spent_usd: f64,
    pub used_tokens: u64,
    pub requests: u64,
}

#[derive(Debug, Clone, Default)]
struct TenantDayBucket {
    day_bucket: u64,
    spent_usd: f64,
    used_tokens: u64,
    requests: u64,
}

fn current_utc_day_bucket() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400)
}

pub trait BudgetStore: Send + Sync {
    fn check_budget(
        &self,
        tenant_id: &str,
        limit_usd: Option<f64>,
        limit_tokens: Option<u64>,
    ) -> BudgetDecision;
    fn record_usage(&self, tenant_id: &str, cost_usd: f64, tokens: u64);
    fn snapshot(&self) -> Vec<TenantSpendSnapshot>;
}

#[derive(Debug, Default)]
pub struct TenantBudgetTracker {
    buckets: Mutex<HashMap<String, TenantDayBucket>>,
}

impl TenantBudgetTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn check_budget(
        &self,
        tenant_id: &str,
        limit_usd: Option<f64>,
        limit_tokens: Option<u64>,
    ) -> BudgetDecision {
        self.check_budget_at(tenant_id, limit_usd, limit_tokens, current_utc_day_bucket())
    }

    #[must_use]
    pub fn check_budget_at(
        &self,
        tenant_id: &str,
        limit_usd: Option<f64>,
        limit_tokens: Option<u64>,
        day_bucket: u64,
    ) -> BudgetDecision {
        let map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (spent_usd, used_tokens) = match map.get(tenant_id) {
            Some(entry) if entry.day_bucket == day_bucket => (entry.spent_usd, entry.used_tokens),
            _ => (0.0, 0),
        };

        let usd_ok = limit_usd.is_none_or(|lim| spent_usd < lim);
        let tok_ok = limit_tokens.is_none_or(|lim| used_tokens < lim);

        BudgetDecision {
            allowed: usd_ok && tok_ok,
            spent_usd,
            limit_usd,
            used_tokens,
            limit_tokens,
        }
    }

    pub fn record_usage(&self, tenant_id: &str, cost_usd: f64, tokens: u64) {
        self.record_usage_at(tenant_id, cost_usd, tokens, current_utc_day_bucket());
    }

    pub fn record_usage_at(&self, tenant_id: &str, cost_usd: f64, tokens: u64, day_bucket: u64) {
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map
            .entry(tenant_id.to_string())
            .or_insert_with(|| TenantDayBucket {
                day_bucket,
                spent_usd: 0.0,
                used_tokens: 0,
                requests: 0,
            });
        if entry.day_bucket != day_bucket {
            entry.day_bucket = day_bucket;
            entry.spent_usd = 0.0;
            entry.used_tokens = 0;
            entry.requests = 0;
        }
        entry.spent_usd += cost_usd.max(0.0);
        entry.used_tokens = entry.used_tokens.saturating_add(tokens);
        entry.requests = entry.requests.saturating_add(1);
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<TenantSpendSnapshot> {
        self.snapshot_at(current_utc_day_bucket())
    }

    #[must_use]
    pub fn snapshot_at(&self, day_bucket: u64) -> Vec<TenantSpendSnapshot> {
        let map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<TenantSpendSnapshot> = map
            .iter()
            .filter(|(_, b)| b.day_bucket == day_bucket)
            .map(|(tenant_id, b)| TenantSpendSnapshot {
                tenant_id: tenant_id.clone(),
                day_bucket: b.day_bucket,
                spent_usd: b.spent_usd,
                used_tokens: b.used_tokens,
                requests: b.requests,
            })
            .collect();
        out.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
        out
    }
}

impl BudgetStore for TenantBudgetTracker {
    fn check_budget(
        &self,
        tenant_id: &str,
        limit_usd: Option<f64>,
        limit_tokens: Option<u64>,
    ) -> BudgetDecision {
        Self::check_budget(self, tenant_id, limit_usd, limit_tokens)
    }

    fn record_usage(&self, tenant_id: &str, cost_usd: f64, tokens: u64) {
        Self::record_usage(self, tenant_id, cost_usd, tokens);
    }

    fn snapshot(&self) -> Vec<TenantSpendSnapshot> {
        Self::snapshot(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_token_usage_across_major_providers() {
        let openai = extract_token_usage(&json!({
            "usage": {"prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165}
        }))
        .expect("openai usage");
        assert_eq!(openai.prompt_tokens, 120);
        assert_eq!(openai.completion_tokens, 45);
        assert_eq!(openai.total_tokens, 165);
        assert!(!openai.estimated);

        let gemini = extract_token_usage(&json!({
            "usageMetadata": {"promptTokenCount": 80, "candidatesTokenCount": 20, "totalTokenCount": 100}
        }))
        .expect("gemini usage");
        assert_eq!(gemini.total_tokens, 100);

        let ollama = extract_token_usage(&json!({
            "prompt_eval_count": 50,
            "eval_count": 30
        }))
        .expect("ollama usage");
        assert_eq!(ollama.total_tokens, 80);

        let bedrock = extract_token_usage(&json!({
            "usage": {"inputTokens": 200, "outputTokens": 100}
        }))
        .expect("bedrock usage");
        assert_eq!(bedrock.total_tokens, 300);
    }

    #[test]
    fn calculates_model_cost_and_enforces_daily_tenant_budgets() {
        let finops = FinOpsConfig {
            enabled: true,
            model_prices: vec![ModelPrice {
                model_glob: "custom-pro*".to_string(),
                input_per_1m_usd: 10.0,
                output_per_1m_usd: 20.0,
            }],
        };
        assert!(finops.validate().is_ok());

        let usage = TokenUsage::new(100_000, 50_000, false);
        let cost = finops.estimate_cost_usd(Some("custom-pro-v1"), &usage);
        assert!((cost - 2.0).abs() < 1e-9);

        let local_cost = finops.estimate_cost_usd(Some("qwen2.5:1.5b"), &usage);
        assert!((local_cost - 0.0).abs() < 1e-9);

        let tracker = TenantBudgetTracker::new();
        let day_1 = 20_500;
        assert!(tracker.check_budget_at("acme", Some(1.5), Some(200_000), day_1).allowed);

        tracker.record_usage_at("acme", 1.6, 150_000, day_1);
        let blocked = tracker.check_budget_at("acme", Some(1.5), Some(200_000), day_1);
        assert!(!blocked.allowed);

        let next_day = tracker.check_budget_at("acme", Some(1.5), Some(200_000), day_1 + 1);
        assert!(next_day.allowed);
        assert_eq!(next_day.used_tokens, 0);
    }
}
