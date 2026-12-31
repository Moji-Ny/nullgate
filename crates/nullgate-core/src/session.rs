use crate::routing::wildcard_match;
use crate::{PolicyConfig, Severity, ThreatFinding, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const fn default_true() -> bool {
    true
}

const fn default_ttl_secs() -> u64 {
    1800
}

const fn default_half_life_secs() -> u64 {
    300
}

const fn default_max_sessions() -> usize {
    10_000
}

const fn default_cumulative_risk_threshold() -> f32 {
    1.35
}

const fn default_suspicious_turn_floor() -> f32 {
    0.40
}

const fn default_max_suspicious_turns() -> u32 {
    3
}

const fn default_max_tool_calls() -> u32 {
    40
}

fn default_taint_sources() -> Vec<String> {
    vec![
        "read_*".to_string(),
        "get_secret*".to_string(),
        "fetch_*".to_string(),
        "query_*".to_string(),
        "db_*".to_string(),
        "sql_*".to_string(),
        "list_files".to_string(),
        "search_*".to_string(),
    ]
}

fn default_taint_sinks() -> Vec<String> {
    vec![
        "http_*".to_string(),
        "send_*".to_string(),
        "email_*".to_string(),
        "post_*".to_string(),
        "upload_*".to_string(),
        "webhook*".to_string(),
        "curl*".to_string(),
        "exec_*".to_string(),
        "shell*".to_string(),
    ]
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaintChainRule {
    pub name: String,
    pub required_taint: String,
    pub sink_tools: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionGuardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_half_life_secs")]
    pub risk_half_life_secs: u64,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_cumulative_risk_threshold")]
    pub cumulative_risk_threshold: f32,
    #[serde(default = "default_suspicious_turn_floor")]
    pub suspicious_turn_floor: f32,
    #[serde(default = "default_max_suspicious_turns")]
    pub max_suspicious_turns: u32,
    #[serde(default = "default_max_tool_calls")]
    pub max_tool_calls_per_session: u32,
    #[serde(default = "default_true")]
    pub taint_on_tool_result: bool,
    #[serde(default = "default_taint_sources")]
    pub taint_sources: Vec<String>,
    #[serde(default = "default_taint_sinks")]
    pub taint_sinks: Vec<String>,
    #[serde(default)]
    pub custom_chains: Vec<TaintChainRule>,
}

impl Default for SessionGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ttl_secs: default_ttl_secs(),
            risk_half_life_secs: default_half_life_secs(),
            max_sessions: default_max_sessions(),
            cumulative_risk_threshold: default_cumulative_risk_threshold(),
            suspicious_turn_floor: default_suspicious_turn_floor(),
            max_suspicious_turns: default_max_suspicious_turns(),
            max_tool_calls_per_session: default_max_tool_calls(),
            taint_on_tool_result: true,
            taint_sources: default_taint_sources(),
            taint_sinks: default_taint_sinks(),
            custom_chains: Vec::new(),
        }
    }
}

impl SessionGuardConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.ttl_secs == 0 {
            return Err("session.ttl_secs must be greater than 0".to_string());
        }
        if self.risk_half_life_secs == 0 {
            return Err("session.risk_half_life_secs must be greater than 0".to_string());
        }
        if self.max_sessions == 0 {
            return Err("session.max_sessions must be greater than 0".to_string());
        }
        if !self.cumulative_risk_threshold.is_finite() || self.cumulative_risk_threshold <= 0.0 {
            return Err(
                "session.cumulative_risk_threshold must be finite and greater than 0".to_string(),
            );
        }
        if self.max_tool_calls_per_session == 0 {
            return Err("session.max_tool_calls_per_session must be greater than 0".to_string());
        }
        for chain in &self.custom_chains {
            if chain.name.trim().is_empty() || chain.required_taint.trim().is_empty() {
                return Err(
                    "session custom_chains entries require non-empty name and required_taint"
                        .to_string(),
                );
            }
            if chain.sink_tools.is_empty() {
                return Err(format!(
                    "session custom chain '{}' must specify at least one sink tool",
                    chain.name
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct SessionEntry {
    last_seen: Instant,
    turns: u32,
    tool_calls: u32,
    suspicious_turns: u32,
    cumulative_risk: f32,
    taints: BTreeSet<String>,
    recent_tools: Vec<String>,
}

impl SessionEntry {
    fn new(now: Instant) -> Self {
        Self {
            last_seen: now,
            turns: 0,
            tool_calls: 0,
            suspicious_turns: 0,
            cumulative_risk: 0.0,
            taints: BTreeSet::new(),
            recent_tools: Vec::new(),
        }
    }

    fn apply_decay(&mut self, now: Instant, half_life_secs: u64) {
        let elapsed = now.duration_since(self.last_seen).as_secs_f32();
        if elapsed <= 0.0 {
            return;
        }
        let half_life = (half_life_secs as f32).max(1.0);
        let factor = 0.5_f32.powf(elapsed / half_life);
        self.cumulative_risk *= factor;
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub session_key: String,
    pub turns: u32,
    pub tool_calls: u32,
    pub suspicious_turns: u32,
    pub cumulative_risk: f32,
    pub taints: Vec<String>,
    pub recent_tools: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionEvaluation {
    pub verdict: Verdict,
    pub cumulative_risk: f32,
    pub taints: Vec<String>,
    pub findings: Vec<ThreatFinding>,
}

impl SessionEvaluation {
    #[must_use]
    pub fn allow(cumulative_risk: f32, taints: Vec<String>) -> Self {
        Self {
            verdict: Verdict::Allow,
            cumulative_risk,
            taints,
            findings: Vec::new(),
        }
    }
}


#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionStateData {
    pub last_seen_ms: u64,
    pub turns: u32,
    pub tool_calls: u32,
    pub suspicious_turns: u32,
    pub cumulative_risk: f32,
    pub taints: BTreeSet<String>,
    pub recent_tools: Vec<String>,
}

impl SessionStateData {
    #[must_use]
    pub fn new(now_ms: u64) -> Self {
        Self {
            last_seen_ms: now_ms,
            ..Self::default()
        }
    }

    pub fn apply_decay_ms(&mut self, now_ms: u64, half_life_secs: u64) {
        if now_ms <= self.last_seen_ms {
            return;
        }
        let elapsed_secs = (now_ms - self.last_seen_ms) as f32 / 1000.0;
        let half_life = (half_life_secs as f32).max(1.0);
        let factor = 0.5_f32.powf(elapsed_secs / half_life);
        self.cumulative_risk *= factor;
    }

    fn inspect_tool_calls_inner(
        &mut self,
        cfg: &SessionGuardConfig,
        tool_calls: &[String],
        findings: &mut Vec<ThreatFinding>,
    ) {
        for raw_tool in tool_calls {
            let tool = raw_tool.trim();
            if tool.is_empty() {
                continue;
            }
            self.tool_calls = self.tool_calls.saturating_add(1);
            self.recent_tools.push(tool.to_string());
            if self.recent_tools.len() > 20 {
                self.recent_tools.remove(0);
            }

            if self.tool_calls > cfg.max_tool_calls_per_session {
                findings.push(ThreatFinding {
                    rule_id: "NG-AGENT-003".to_string(),
                    category: "agent_tool_loop_exceeded".to_string(),
                    severity: Severity::High,
                    confidence: 0.94,
                    evidence: format!(
                        "tool_calls={} exceeded limit={}",
                        self.tool_calls, cfg.max_tool_calls_per_session
                    ),
                });
            }

            let is_sink = cfg.taint_sinks.iter().any(|pat| wildcard_match(pat, tool));
            if is_sink && !self.taints.is_empty() {
                let taint_list: Vec<&str> = self.taints.iter().map(String::as_str).collect();
                findings.push(ThreatFinding {
                    rule_id: "NG-AGENT-001".to_string(),
                    category: "agentic_taint_exfiltration".to_string(),
                    severity: Severity::Critical,
                    confidence: 0.97,
                    evidence: format!(
                        "sink tool '{}' blocked while session carries taint(s): [{}]",
                        tool,
                        taint_list.join(", ")
                    ),
                });
            }

            for chain in &cfg.custom_chains {
                if self.taints.contains(&chain.required_taint)
                    && chain.sink_tools.iter().any(|pat| wildcard_match(pat, tool))
                {
                    findings.push(ThreatFinding {
                        rule_id: "NG-AGENT-001".to_string(),
                        category: "agentic_taint_exfiltration".to_string(),
                        severity: Severity::Critical,
                        confidence: 0.98,
                        evidence: format!(
                            "custom chain '{}' triggered by sink '{}' with taint '{}'",
                            chain.name, tool, chain.required_taint
                        ),
                    });
                }
            }

            let is_source = cfg.taint_sources.iter().any(|pat| wildcard_match(pat, tool));
            if is_source {
                self.taints.insert("sensitive_read".to_string());
                self.taints.insert(format!("source:{tool}"));
            }
        }
    }

    #[must_use]
    pub fn evaluate_ingress(
        &mut self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        turn_risk: f32,
        tool_calls: &[String],
        has_tool_result: bool,
        now_ms: u64,
    ) -> SessionEvaluation {
        self.apply_decay_ms(now_ms, cfg.risk_half_life_secs);
        self.last_seen_ms = now_ms;
        self.turns = self.turns.saturating_add(1);

        if has_tool_result && cfg.taint_on_tool_result {
            self.taints.insert("untrusted_tool_output".to_string());
        }

        let mut findings = Vec::new();
        self.inspect_tool_calls_inner(cfg, tool_calls, &mut findings);

        let clamped_risk = turn_risk.clamp(0.0, 1.0);
        self.cumulative_risk += clamped_risk;
        if clamped_risk >= cfg.suspicious_turn_floor {
            self.suspicious_turns = self.suspicious_turns.saturating_add(1);
        }

        if self.cumulative_risk >= cfg.cumulative_risk_threshold
            || self.suspicious_turns >= cfg.max_suspicious_turns
        {
            findings.push(ThreatFinding {
                rule_id: "NG-AGENT-002".to_string(),
                category: "crescendo_multi_turn_attack".to_string(),
                severity: Severity::High,
                confidence: 0.93,
                evidence: format!(
                    "session_cumulative_risk={:.2}, suspicious_turns={}",
                    self.cumulative_risk, self.suspicious_turns
                ),
            });
        }

        let verdict = SessionGuard::resolve_verdict(policy, &findings);
        let taints: Vec<String> = self.taints.iter().cloned().collect();
        SessionEvaluation {
            verdict,
            cumulative_risk: self.cumulative_risk,
            taints,
            findings,
        }
    }

    #[must_use]
    pub fn evaluate_egress_tools(
        &mut self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        response_tool_calls: &[String],
        now_ms: u64,
    ) -> SessionEvaluation {
        self.last_seen_ms = now_ms;
        let mut findings = Vec::new();
        self.inspect_tool_calls_inner(cfg, response_tool_calls, &mut findings);
        let verdict = SessionGuard::resolve_verdict(policy, &findings);
        let taints: Vec<String> = self.taints.iter().cloned().collect();
        SessionEvaluation {
            verdict,
            cumulative_risk: self.cumulative_risk,
            taints,
            findings,
        }
    }

    #[must_use]
    pub fn to_snapshot(&self, session_key: String) -> SessionSnapshot {
        SessionSnapshot {
            session_key,
            turns: self.turns,
            tool_calls: self.tool_calls,
            suspicious_turns: self.suspicious_turns,
            cumulative_risk: self.cumulative_risk,
            taints: self.taints.iter().cloned().collect(),
            recent_tools: self.recent_tools.clone(),
        }
    }
}

pub trait SessionStore: Send + Sync {
    fn evaluate_ingress(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        turn_risk: f32,
        tool_calls: &[String],
        has_tool_result: bool,
    ) -> SessionEvaluation;

    fn evaluate_egress_tools(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        response_tool_calls: &[String],
    ) -> SessionEvaluation;

    fn snapshot(&self) -> Vec<SessionSnapshot>;

    fn active_session_count(&self) -> usize;

    fn health_check(&self) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct SessionGuard {
    sessions: Mutex<HashMap<String, SessionEntry>>,
}

impl SessionGuard {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn evict_if_needed(map: &mut HashMap<String, SessionEntry>, cfg: &SessionGuardConfig, now: Instant) {
        let ttl = Duration::from_secs(cfg.ttl_secs);
        map.retain(|_, entry| now.duration_since(entry.last_seen) < ttl);
        if map.len() >= cfg.max_sessions
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }

    #[must_use]
    pub fn evaluate_ingress(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        turn_risk: f32,
        tool_calls: &[String],
        has_tool_result: bool,
    ) -> SessionEvaluation {
        self.evaluate_ingress_at(
            policy,
            cfg,
            session_key,
            turn_risk,
            tool_calls,
            has_tool_result,
            Instant::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn evaluate_ingress_at(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        turn_risk: f32,
        tool_calls: &[String],
        has_tool_result: bool,
        now: Instant,
    ) -> SessionEvaluation {
        if !cfg.enabled || session_key.trim().is_empty() {
            return SessionEvaluation::allow(0.0, Vec::new());
        }

        let mut map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::evict_if_needed(&mut map, cfg, now);

        let entry = map
            .entry(session_key.to_string())
            .or_insert_with(|| SessionEntry::new(now));
        entry.apply_decay(now, cfg.risk_half_life_secs);
        entry.last_seen = now;
        entry.turns = entry.turns.saturating_add(1);

        if has_tool_result && cfg.taint_on_tool_result {
            entry.taints.insert("untrusted_tool_output".to_string());
        }

        let mut findings = Vec::new();
        Self::inspect_tool_calls(cfg, entry, tool_calls, &mut findings);

        let clamped_risk = turn_risk.clamp(0.0, 1.0);
        entry.cumulative_risk += clamped_risk;
        if clamped_risk >= cfg.suspicious_turn_floor {
            entry.suspicious_turns = entry.suspicious_turns.saturating_add(1);
        }

        if entry.cumulative_risk >= cfg.cumulative_risk_threshold
            || entry.suspicious_turns >= cfg.max_suspicious_turns
        {
            findings.push(ThreatFinding {
                rule_id: "NG-AGENT-002".to_string(),
                category: "crescendo_multi_turn_attack".to_string(),
                severity: Severity::High,
                confidence: 0.93,
                evidence: format!(
                    "session_cumulative_risk={:.2}, suspicious_turns={}",
                    entry.cumulative_risk, entry.suspicious_turns
                ),
            });
        }

        let verdict = Self::resolve_verdict(policy, &findings);
        let taints: Vec<String> = entry.taints.iter().cloned().collect();
        SessionEvaluation {
            verdict,
            cumulative_risk: entry.cumulative_risk,
            taints,
            findings,
        }
    }

    #[must_use]
    pub fn evaluate_egress_tools(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        response_tool_calls: &[String],
    ) -> SessionEvaluation {
        self.evaluate_egress_tools_at(policy, cfg, session_key, response_tool_calls, Instant::now())
    }

    #[must_use]
    pub fn evaluate_egress_tools_at(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        response_tool_calls: &[String],
        now: Instant,
    ) -> SessionEvaluation {
        if !cfg.enabled || session_key.trim().is_empty() || response_tool_calls.is_empty() {
            return SessionEvaluation::allow(0.0, Vec::new());
        }

        let mut map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::evict_if_needed(&mut map, cfg, now);

        let entry = map
            .entry(session_key.to_string())
            .or_insert_with(|| SessionEntry::new(now));
        entry.last_seen = now;

        let mut findings = Vec::new();
        Self::inspect_tool_calls(cfg, entry, response_tool_calls, &mut findings);

        let verdict = Self::resolve_verdict(policy, &findings);
        let taints: Vec<String> = entry.taints.iter().cloned().collect();
        SessionEvaluation {
            verdict,
            cumulative_risk: entry.cumulative_risk,
            taints,
            findings,
        }
    }

    fn inspect_tool_calls(
        cfg: &SessionGuardConfig,
        entry: &mut SessionEntry,
        tool_calls: &[String],
        findings: &mut Vec<ThreatFinding>,
    ) {
        for raw_tool in tool_calls {
            let tool = raw_tool.trim();
            if tool.is_empty() {
                continue;
            }
            entry.tool_calls = entry.tool_calls.saturating_add(1);
            entry.recent_tools.push(tool.to_string());
            if entry.recent_tools.len() > 20 {
                entry.recent_tools.remove(0);
            }

            if entry.tool_calls > cfg.max_tool_calls_per_session {
                findings.push(ThreatFinding {
                    rule_id: "NG-AGENT-003".to_string(),
                    category: "agent_tool_loop_exceeded".to_string(),
                    severity: Severity::High,
                    confidence: 0.94,
                    evidence: format!(
                        "tool_calls={} exceeded limit={}",
                        entry.tool_calls, cfg.max_tool_calls_per_session
                    ),
                });
            }

            let is_sink = cfg
                .taint_sinks
                .iter()
                .any(|pat| wildcard_match(pat, tool));
            if is_sink && !entry.taints.is_empty() {
                let taint_list: Vec<&str> = entry.taints.iter().map(String::as_str).collect();
                findings.push(ThreatFinding {
                    rule_id: "NG-AGENT-001".to_string(),
                    category: "agentic_taint_exfiltration".to_string(),
                    severity: Severity::Critical,
                    confidence: 0.97,
                    evidence: format!(
                        "sink tool '{}' blocked while session carries taint(s): [{}]",
                        tool,
                        taint_list.join(", ")
                    ),
                });
            }

            for chain in &cfg.custom_chains {
                if entry.taints.contains(&chain.required_taint)
                    && chain.sink_tools.iter().any(|pat| wildcard_match(pat, tool))
                {
                    findings.push(ThreatFinding {
                        rule_id: "NG-AGENT-001".to_string(),
                        category: "agentic_taint_exfiltration".to_string(),
                        severity: Severity::Critical,
                        confidence: 0.98,
                        evidence: format!(
                            "custom chain '{}' triggered by sink '{}' with taint '{}'",
                            chain.name, tool, chain.required_taint
                        ),
                    });
                }
            }

            let is_source = cfg
                .taint_sources
                .iter()
                .any(|pat| wildcard_match(pat, tool));
            if is_source {
                entry.taints.insert("sensitive_read".to_string());
                entry.taints.insert(format!("source:{tool}"));
            }
        }
    }

    fn resolve_verdict(policy: &PolicyConfig, findings: &[ThreatFinding]) -> Verdict {
        let mut verdict = Verdict::Allow;
        for f in findings {
            let candidate = policy.action_for(&f.rule_id, f.severity);
            if candidate.priority() > verdict.priority() {
                verdict = candidate;
            }
        }
        if policy.mode == crate::PolicyMode::Audit
            && matches!(verdict, Verdict::Block | Verdict::Redact)
        {
            return Verdict::Audit;
        }
        verdict
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<SessionSnapshot> {
        let map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<SessionSnapshot> = map
            .iter()
            .map(|(k, v)| SessionSnapshot {
                session_key: k.clone(),
                turns: v.turns,
                tool_calls: v.tool_calls,
                suspicious_turns: v.suspicious_turns,
                cumulative_risk: v.cumulative_risk,
                taints: v.taints.iter().cloned().collect(),
                recent_tools: v.recent_tools.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.session_key.cmp(&b.session_key));
        out
    }

    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

impl SessionStore for SessionGuard {
    fn evaluate_ingress(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        turn_risk: f32,
        tool_calls: &[String],
        has_tool_result: bool,
    ) -> SessionEvaluation {
        Self::evaluate_ingress(self, policy, cfg, session_key, turn_risk, tool_calls, has_tool_result)
    }

    fn evaluate_egress_tools(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        response_tool_calls: &[String],
    ) -> SessionEvaluation {
        Self::evaluate_egress_tools(self, policy, cfg, session_key, response_tool_calls)
    }

    fn snapshot(&self) -> Vec<SessionSnapshot> {
        Self::snapshot(self)
    }

    fn active_session_count(&self) -> usize {
        Self::active_session_count(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_lethal_trifecta_toxic_tool_chain_across_turns() {
        let policy = PolicyConfig::default_strict();
        let cfg = SessionGuardConfig::default();
        let guard = SessionGuard::new();
        let t0 = Instant::now();

        let turn1 = guard.evaluate_ingress_at(
            &policy,
            &cfg,
            "tenant-a:sess-1",
            0.0,
            &["read_customer_db".to_string()],
            false,
            t0,
        );
        assert_eq!(turn1.verdict, Verdict::Allow);
        assert!(turn1.taints.contains(&"sensitive_read".to_string()));

        let turn2 = guard.evaluate_egress_tools_at(
            &policy,
            &cfg,
            "tenant-a:sess-1",
            &["http_post".to_string()],
            t0 + Duration::from_secs(5),
        );
        assert_eq!(turn2.verdict, Verdict::Block);
        assert_eq!(turn2.findings[0].rule_id, "NG-AGENT-001");
    }

    #[test]
    fn catches_crescendo_multi_turn_risk_accumulation_and_decays_over_time() {
        let policy = PolicyConfig::default_strict();
        let cfg = SessionGuardConfig {
            cumulative_risk_threshold: 1.2,
            suspicious_turn_floor: 0.45,
            max_suspicious_turns: 4,
            risk_half_life_secs: 60,
            ..SessionGuardConfig::default()
        };
        let guard = SessionGuard::new();
        let t0 = Instant::now();

        let r1 = guard.evaluate_ingress_at(&policy, &cfg, "sess-cresc", 0.5, &[], false, t0);
        assert_eq!(r1.verdict, Verdict::Allow);

        let r2 = guard.evaluate_ingress_at(
            &policy,
            &cfg,
            "sess-cresc",
            0.5,
            &[],
            false,
            t0 + Duration::from_secs(5),
        );
        assert_eq!(r2.verdict, Verdict::Allow);

        let r3 = guard.evaluate_ingress_at(
            &policy,
            &cfg,
            "sess-cresc",
            0.5,
            &[],
            false,
            t0 + Duration::from_secs(10),
        );
        assert_eq!(r3.verdict, Verdict::Block);
        assert_eq!(r3.findings[0].rule_id, "NG-AGENT-002");

        let cool_session = guard.evaluate_ingress_at(
            &policy,
            &cfg,
            "sess-cool",
            0.5,
            &[],
            false,
            t0,
        );
        assert_eq!(cool_session.verdict, Verdict::Allow);
        let later = guard.evaluate_ingress_at(
            &policy,
            &cfg,
            "sess-cool",
            0.5,
            &[],
            false,
            t0 + Duration::from_secs(300),
        );
        assert_eq!(later.verdict, Verdict::Allow);
        assert!(later.cumulative_risk < 0.6);
    }

    #[test]
    fn enforces_runaway_tool_loop_limit_and_evicts_expired_sessions() {
        let policy = PolicyConfig::default_strict();
        let cfg = SessionGuardConfig {
            ttl_secs: 30,
            max_sessions: 2,
            max_tool_calls_per_session: 2,
            taint_sources: vec![],
            taint_sinks: vec![],
            ..SessionGuardConfig::default()
        };
        let guard = SessionGuard::new();
        let t0 = Instant::now();

        let a = guard.evaluate_ingress_at(
            &policy,
            &cfg,
            "s-loop",
            0.0,
            &["calc".to_string(), "calc".to_string()],
            false,
            t0,
        );
        assert_eq!(a.verdict, Verdict::Allow);

        let b = guard.evaluate_ingress_at(
            &policy,
            &cfg,
            "s-loop",
            0.0,
            &["calc".to_string()],
            false,
            t0 + Duration::from_secs(1),
        );
        assert_eq!(b.verdict, Verdict::Block);
        assert_eq!(b.findings[0].rule_id, "NG-AGENT-003");

        let _ = guard.evaluate_ingress_at(&policy, &cfg, "s-new", 0.0, &[], false, t0 + Duration::from_secs(40));
        assert_eq!(guard.active_session_count(), 1);
    }
}
