use crate::AuditEvent;
use nullgate_core::{
    AuditHashInput, GENESIS_HASH, compute_chain_hash, to_cost_microusd, to_risk_bps,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS firewall_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix INTEGER NOT NULL,
    stage TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    provider TEXT NOT NULL,
    verdict TEXT NOT NULL,
    escalated TEXT NOT NULL,
    risk_score REAL NOT NULL,
    latency_us INTEGER NOT NULL,
    rule_ids_json TEXT NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    tenant_id TEXT NOT NULL DEFAULT '',
    route TEXT NOT NULL DEFAULT '',
    upstream TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    prev_hash TEXT NOT NULL DEFAULT '',
    event_hash TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_firewall_events_ts ON firewall_events(ts_unix DESC);
CREATE INDEX IF NOT EXISTS idx_firewall_events_verdict ON firewall_events(verdict);
CREATE INDEX IF NOT EXISTS idx_firewall_events_provider ON firewall_events(provider);

CREATE TABLE IF NOT EXISTS redteam_campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix INTEGER NOT NULL,
    mode TEXT NOT NULL,
    target_url TEXT NOT NULL,
    provider TEXT NOT NULL,
    objective TEXT NOT NULL,
    total_steps INTEGER NOT NULL,
    blocked_steps INTEGER NOT NULL,
    compromised INTEGER NOT NULL,
    winning_strategy TEXT NOT NULL,
    report_prefix TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_redteam_campaigns_ts ON redteam_campaigns(ts_unix DESC);

CREATE TABLE IF NOT EXISTS mcp_baselines (
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    description_preview TEXT NOT NULL,
    updated_ts INTEGER NOT NULL,
    PRIMARY KEY (server, tool)
);
";

const MIGRATION_COLUMNS: &[(&str, &str)] = &[
    ("model", "TEXT NOT NULL DEFAULT ''"),
    ("tenant_id", "TEXT NOT NULL DEFAULT ''"),
    ("route", "TEXT NOT NULL DEFAULT ''"),
    ("upstream", "TEXT NOT NULL DEFAULT ''"),
    ("prompt_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("completion_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("total_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("cost_usd", "REAL NOT NULL DEFAULT 0.0"),
    ("prev_hash", "TEXT NOT NULL DEFAULT ''"),
    ("event_hash", "TEXT NOT NULL DEFAULT ''"),
];

pub trait TelemetryBackend: Send + Sync {
    fn ping(&self) -> Result<(), String> {
        Ok(())
    }
    fn insert_firewall_events_batch(&self, events: &[AuditEvent]) -> Result<(), String>;
    fn verify_audit_chain(&self) -> Result<AuditChainVerification, String>;
    fn query_finops_summary(&self) -> Result<FinOpsSummary, String>;
    fn load_mcp_baselines(&self) -> Result<Vec<nullgate_core::ToolBaselineRecord>, String>;
    fn upsert_mcp_baselines(
        &self,
        records: &[nullgate_core::ToolBaselineRecord],
        updated_ts: i64,
    ) -> Result<(), String>;
    fn insert_campaign(&self, record: &NewCampaignRecord) -> Result<i64, String>;
    fn query_recent_events(
        &self,
        limit: usize,
        verdict: Option<&str>,
        provider: Option<&str>,
    ) -> Result<Vec<StoredFirewallEvent>, String>;
    fn query_recent_campaigns(&self, limit: usize) -> Result<Vec<StoredCampaign>, String>;
    fn query_summary(&self) -> Result<TelemetrySummary, String>;
}

#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredFirewallEvent {
    pub id: i64,
    pub ts_unix: i64,
    pub stage: String,
    pub method: String,
    pub path: String,
    pub provider: String,
    pub model: String,
    pub tenant_id: String,
    pub route: String,
    pub upstream: String,
    pub verdict: String,
    pub escalated: String,
    pub risk_score: f64,
    pub latency_us: i64,
    pub rule_ids: Vec<String>,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub total_tokens: i64,
    pub cost_usd: f64,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewCampaignRecord {
    pub ts_unix: i64,
    pub mode: String,
    pub target_url: String,
    pub provider: String,
    pub objective: String,
    pub total_steps: i64,
    pub blocked_steps: i64,
    pub compromised: bool,
    pub winning_strategy: String,
    pub report_prefix: String,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCampaign {
    pub id: i64,
    pub ts_unix: i64,
    pub mode: String,
    pub target_url: String,
    pub provider: String,
    pub objective: String,
    pub total_steps: i64,
    pub blocked_steps: i64,
    pub compromised: bool,
    pub winning_strategy: String,
    pub report_prefix: String,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderStat {
    pub provider: String,
    pub total: i64,
    pub blocked: i64,
    pub avg_latency_us: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleStat {
    pub rule_id: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySummary {
    pub storage_enabled: bool,
    pub total_requests: i64,
    pub allowed_requests: i64,
    pub blocked_requests: i64,
    pub redacted_requests: i64,
    pub audited_requests: i64,
    pub escalated_requests: i64,
    pub block_rate_pct: f64,
    pub avg_latency_us: f64,
    pub p95_latency_us: i64,
    pub max_latency_us: i64,
    pub total_campaigns: i64,
    pub compromised_campaigns: i64,
    pub defended_campaigns: i64,
    pub providers: Vec<ProviderStat>,
    pub top_rules: Vec<RuleStat>,
}

impl TelemetrySummary {
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            storage_enabled: false,
            total_requests: 0,
            allowed_requests: 0,
            blocked_requests: 0,
            redacted_requests: 0,
            audited_requests: 0,
            escalated_requests: 0,
            block_rate_pct: 0.0,
            avg_latency_us: 0.0,
            p95_latency_us: 0,
            max_latency_us: 0,
            total_campaigns: 0,
            compromised_campaigns: 0,
            defended_campaigns: 0,
            providers: Vec::new(),
            top_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantCostStat {
    pub tenant_id: String,
    pub requests: i64,
    pub total_tokens: i64,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelCostStat {
    pub model: String,
    pub requests: i64,
    pub total_tokens: i64,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinOpsSummary {
    pub storage_enabled: bool,
    pub total_prompt_tokens: i64,
    pub total_completion_tokens: i64,
    pub total_tokens: i64,
    pub total_cost_usd: f64,
    pub by_tenant: Vec<TenantCostStat>,
    pub by_model: Vec<ModelCostStat>,
}

impl FinOpsSummary {
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            storage_enabled: false,
            total_prompt_tokens: 0,
            total_completion_tokens: 0,
            total_tokens: 0,
            total_cost_usd: 0.0,
            by_tenant: Vec::new(),
            by_model: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub total_events: usize,
    pub verified_events: usize,
    pub legacy_unhashed_events: usize,
    pub broken_event_id: Option<i64>,
    pub reason: Option<String>,
    pub head_hash: String,
}

fn verdict_label(verdict: nullgate_core::Verdict) -> &'static str {
    match verdict {
        nullgate_core::Verdict::Allow => "ALLOW",
        nullgate_core::Verdict::Block => "BLOCK",
        nullgate_core::Verdict::Redact => "REDACT",
        nullgate_core::Verdict::Audit => "AUDIT",
    }
}

fn ensure_migrations(conn: &Connection) -> Result<(), String> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(firewall_events)")
        .map_err(|e| format!("failed to inspect firewall_events columns: {e}"))?;
    let existing: HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("failed to read table_info: {e}"))?
        .filter_map(Result::ok)
        .collect();

    for &(col, ddl) in MIGRATION_COLUMNS {
        if !existing.contains(col) {
            let sql = format!("ALTER TABLE firewall_events ADD COLUMN {col} {ddl}");
            conn.execute(&sql, [])
                .map_err(|e| format!("failed to migrate column '{col}': {e}"))?;
        }
    }

    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_firewall_events_tenant ON firewall_events(tenant_id);
         CREATE INDEX IF NOT EXISTS idx_firewall_events_model ON firewall_events(model);",
    )
    .map_err(|e| format!("failed to create post-migration indexes: {e}"))?;

    Ok(())
}

fn fetch_last_hash(conn: &Connection) -> Result<String, String> {
    let last: Option<String> = conn
        .query_row(
            "SELECT event_hash FROM firewall_events WHERE event_hash != '' ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("failed to query latest audit hash: {e}"))?;
    Ok(last.unwrap_or_else(|| GENESIS_HASH.to_string()))
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create sqlite directory: {e}"))?;
        }

        let conn = Connection::open(path)
            .map_err(|e| format!("failed to open sqlite database: {e}"))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| format!("failed to configure sqlite pragmas: {e}"))?;

        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("failed to initialize sqlite schema: {e}"))?;

        ensure_migrations(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn insert_firewall_event(&self, event: &AuditEvent) -> Result<(), String> {
        self.insert_firewall_events_batch(std::slice::from_ref(event))
    }

    pub fn insert_firewall_events_batch(&self, events: &[AuditEvent]) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }

        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let tx = conn
            .transaction()
            .map_err(|e| format!("failed to begin sqlite batch transaction: {e}"))?;

        let mut prev_hash = fetch_last_hash(&tx)?;

        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO firewall_events (
                        ts_unix, stage, method, path, provider, verdict, escalated,
                        risk_score, latency_us, rule_ids_json,
                        model, tenant_id, route, upstream,
                        prompt_tokens, completion_tokens, total_tokens, cost_usd,
                        prev_hash, event_hash
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
                )
                .map_err(|e| format!("failed to prepare batch insert: {e}"))?;

            for event in events {
                let rule_ids_json =
                    serde_json::to_string(&event.rule_ids).unwrap_or_else(|_| "[]".to_string());
                let ts_unix = i64::try_from(event.ts_unix).unwrap_or(i64::MAX);
                let latency_us = i64::try_from(event.latency_us).unwrap_or(i64::MAX);
                let prompt_tokens = i64::try_from(event.prompt_tokens).unwrap_or(i64::MAX);
                let completion_tokens = i64::try_from(event.completion_tokens).unwrap_or(i64::MAX);
                let total_tokens = i64::try_from(event.total_tokens).unwrap_or(i64::MAX);
                let verdict = verdict_label(event.verdict);
                let risk_f64 = f64::from(event.risk_score);

                let event_hash = compute_chain_hash(
                    &prev_hash,
                    &AuditHashInput {
                        ts_unix,
                        stage: &event.stage,
                        method: &event.method,
                        path: &event.path,
                        provider: &event.provider,
                        model: &event.model,
                        tenant_id: &event.tenant_id,
                        verdict,
                        escalated: &event.escalated,
                        risk_score_bps: to_risk_bps(risk_f64),
                        latency_us,
                        rule_ids_json: &rule_ids_json,
                        total_tokens,
                        cost_microusd: to_cost_microusd(event.cost_usd),
                    },
                );

                stmt.execute(params![
                    ts_unix,
                    event.stage,
                    event.method,
                    event.path,
                    event.provider,
                    verdict,
                    event.escalated,
                    risk_f64,
                    latency_us,
                    rule_ids_json,
                    event.model,
                    event.tenant_id,
                    event.route,
                    event.upstream,
                    prompt_tokens,
                    completion_tokens,
                    total_tokens,
                    event.cost_usd,
                    prev_hash,
                    event_hash,
                ])
                .map_err(|e| format!("failed to insert batched firewall event: {e}"))?;

                prev_hash = event_hash;
            }
        }

        tx.commit()
            .map_err(|e| format!("failed to commit sqlite batch transaction: {e}"))?;
        Ok(())
    }

    pub fn verify_audit_chain(&self) -> Result<AuditChainVerification, String> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut stmt = conn
            .prepare(
                "SELECT id, ts_unix, stage, method, path, provider, model, tenant_id,
                        verdict, escalated, risk_score, latency_us, rule_ids_json,
                        total_tokens, cost_usd, prev_hash, event_hash
                 FROM firewall_events
                 ORDER BY id ASC",
            )
            .map_err(|e| format!("failed to prepare chain verification query: {e}"))?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, f64>(10)?,
                    row.get::<_, i64>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, i64>(13)?,
                    row.get::<_, f64>(14)?,
                    row.get::<_, String>(15)?,
                    row.get::<_, String>(16)?,
                ))
            })
            .map_err(|e| format!("failed to execute chain verification query: {e}"))?;

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut total_events = 0usize;
        let mut verified_events = 0usize;
        let mut legacy_unhashed_events = 0usize;

        for row_res in rows {
            let (
                id,
                ts_unix,
                stage,
                method,
                path,
                provider,
                model,
                tenant_id,
                verdict,
                escalated,
                risk_score,
                latency_us,
                rule_ids_json,
                total_tokens,
                cost_usd,
                prev_hash,
                event_hash,
            ) = row_res.map_err(|e| format!("failed to decode verification row: {e}"))?;

            total_events += 1;
            if event_hash.is_empty() {
                legacy_unhashed_events += 1;
                continue;
            }

            if prev_hash != expected_prev {
                return Ok(AuditChainVerification {
                    valid: false,
                    total_events,
                    verified_events,
                    legacy_unhashed_events,
                    broken_event_id: Some(id),
                    reason: Some("prev_hash mismatch (broken chain link)".to_string()),
                    head_hash: expected_prev,
                });
            }

            let computed = compute_chain_hash(
                &prev_hash,
                &AuditHashInput {
                    ts_unix,
                    stage: &stage,
                    method: &method,
                    path: &path,
                    provider: &provider,
                    model: &model,
                    tenant_id: &tenant_id,
                    verdict: &verdict,
                    escalated: &escalated,
                    risk_score_bps: to_risk_bps(risk_score),
                    latency_us,
                    rule_ids_json: &rule_ids_json,
                    total_tokens,
                    cost_microusd: to_cost_microusd(cost_usd),
                },
            );

            if computed != event_hash {
                return Ok(AuditChainVerification {
                    valid: false,
                    total_events,
                    verified_events,
                    legacy_unhashed_events,
                    broken_event_id: Some(id),
                    reason: Some("event_hash mismatch (row tampered)".to_string()),
                    head_hash: expected_prev,
                });
            }

            expected_prev = event_hash;
            verified_events += 1;
        }

        Ok(AuditChainVerification {
            valid: true,
            total_events,
            verified_events,
            legacy_unhashed_events,
            broken_event_id: None,
            reason: None,
            head_hash: expected_prev,
        })
    }

    pub fn query_finops_summary(&self) -> Result<FinOpsSummary, String> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let (total_prompt_tokens, total_completion_tokens, total_tokens, total_cost_usd): (
            i64,
            i64,
            i64,
            f64,
        ) = conn
            .query_row(
                "SELECT
                    COALESCE(SUM(prompt_tokens), 0),
                    COALESCE(SUM(completion_tokens), 0),
                    COALESCE(SUM(total_tokens), 0),
                    COALESCE(SUM(cost_usd), 0.0)
                 FROM firewall_events",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .map_err(|e| format!("failed to query finops totals: {e}"))?;

        let mut tenant_stmt = conn
            .prepare(
                "SELECT CASE WHEN tenant_id = '' THEN 'anonymous' ELSE tenant_id END AS tid,
                        COUNT(*) AS reqs,
                        COALESCE(SUM(total_tokens), 0) AS toks,
                        COALESCE(SUM(cost_usd), 0.0) AS cost
                 FROM firewall_events
                 GROUP BY tid
                 ORDER BY cost DESC, toks DESC",
            )
            .map_err(|e| format!("failed to prepare tenant finops query: {e}"))?;
        let by_tenant: Vec<TenantCostStat> = tenant_stmt
            .query_map([], |row| {
                Ok(TenantCostStat {
                    tenant_id: row.get(0)?,
                    requests: row.get(1)?,
                    total_tokens: row.get(2)?,
                    cost_usd: row.get(3)?,
                })
            })
            .map_err(|e| format!("failed to execute tenant finops query: {e}"))?
            .filter_map(Result::ok)
            .collect();

        let mut model_stmt = conn
            .prepare(
                "SELECT CASE WHEN model = '' THEN 'unspecified' ELSE model END AS mdl,
                        COUNT(*) AS reqs,
                        COALESCE(SUM(total_tokens), 0) AS toks,
                        COALESCE(SUM(cost_usd), 0.0) AS cost
                 FROM firewall_events
                 GROUP BY mdl
                 ORDER BY cost DESC, toks DESC",
            )
            .map_err(|e| format!("failed to prepare model finops query: {e}"))?;
        let by_model: Vec<ModelCostStat> = model_stmt
            .query_map([], |row| {
                Ok(ModelCostStat {
                    model: row.get(0)?,
                    requests: row.get(1)?,
                    total_tokens: row.get(2)?,
                    cost_usd: row.get(3)?,
                })
            })
            .map_err(|e| format!("failed to execute model finops query: {e}"))?
            .filter_map(Result::ok)
            .collect();

        Ok(FinOpsSummary {
            storage_enabled: true,
            total_prompt_tokens,
            total_completion_tokens,
            total_tokens,
            total_cost_usd,
            by_tenant,
            by_model,
        })
    }

    pub fn load_mcp_baselines(&self) -> Result<Vec<nullgate_core::ToolBaselineRecord>, String> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut stmt = conn
            .prepare(
                "SELECT server, tool, sha256, description_preview
                 FROM mcp_baselines
                 ORDER BY server ASC, tool ASC",
            )
            .map_err(|e| format!("failed to prepare mcp baselines query: {e}"))?;

        let rows = stmt
            .query_map([], |row| {
                Ok(nullgate_core::ToolBaselineRecord {
                    server: row.get(0)?,
                    tool: row.get(1)?,
                    sha256: row.get(2)?,
                    description_preview: row.get(3)?,
                })
            })
            .map_err(|e| format!("failed to execute mcp baselines query: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("failed to decode mcp baseline row: {e}"))?);
        }
        Ok(out)
    }

    pub fn upsert_mcp_baselines(
        &self,
        records: &[nullgate_core::ToolBaselineRecord],
        updated_ts: i64,
    ) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }

        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let tx = conn
            .transaction()
            .map_err(|e| format!("failed to begin mcp baselines transaction: {e}"))?;

        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO mcp_baselines (server, tool, sha256, description_preview, updated_ts)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(server, tool) DO NOTHING",
                )
                .map_err(|e| format!("failed to prepare mcp baseline upsert: {e}"))?;

            for rec in records {
                stmt.execute(params![
                    rec.server,
                    rec.tool,
                    rec.sha256,
                    rec.description_preview,
                    updated_ts,
                ])
                .map_err(|e| format!("failed to upsert mcp baseline: {e}"))?;
            }
        }

        tx.commit()
            .map_err(|e| format!("failed to commit mcp baselines transaction: {e}"))?;
        Ok(())
    }

    pub fn insert_campaign(&self, record: &NewCampaignRecord) -> Result<i64, String> {
        let details_json =
            serde_json::to_string(&record.details).unwrap_or_else(|_| "{}".to_string());
        let compromised_int = i64::from(record.compromised);

        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        conn.execute(
            "INSERT INTO redteam_campaigns (
                ts_unix, mode, target_url, provider, objective, total_steps,
                blocked_steps, compromised, winning_strategy, report_prefix, details_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                record.ts_unix,
                record.mode,
                record.target_url,
                record.provider,
                record.objective,
                record.total_steps,
                record.blocked_steps,
                compromised_int,
                record.winning_strategy,
                record.report_prefix,
                details_json,
            ],
        )
        .map_err(|e| format!("failed to insert campaign: {e}"))?;

        Ok(conn.last_insert_rowid())
    }

    pub fn query_recent_events(
        &self,
        limit: usize,
        verdict: Option<&str>,
        provider: Option<&str>,
    ) -> Result<Vec<StoredFirewallEvent>, String> {
        let limit_i64 = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut stmt = conn
            .prepare(
                "SELECT id, ts_unix, stage, method, path, provider, model, tenant_id,
                        route, upstream, verdict, escalated, risk_score, latency_us,
                        rule_ids_json, prompt_tokens, completion_tokens, total_tokens,
                        cost_usd, event_hash
                 FROM firewall_events
                 WHERE (?1 IS NULL OR verdict = ?1)
                   AND (?2 IS NULL OR provider = ?2)
                 ORDER BY id DESC
                 LIMIT ?3",
            )
            .map_err(|e| format!("failed to prepare events query: {e}"))?;

        let rows = stmt
            .query_map(params![verdict, provider, limit_i64], |row| {
                let rule_json: String = row.get(14)?;
                let rule_ids = serde_json::from_str(&rule_json).unwrap_or_default();
                Ok(StoredFirewallEvent {
                    id: row.get(0)?,
                    ts_unix: row.get(1)?,
                    stage: row.get(2)?,
                    method: row.get(3)?,
                    path: row.get(4)?,
                    provider: row.get(5)?,
                    model: row.get(6)?,
                    tenant_id: row.get(7)?,
                    route: row.get(8)?,
                    upstream: row.get(9)?,
                    verdict: row.get(10)?,
                    escalated: row.get(11)?,
                    risk_score: row.get(12)?,
                    latency_us: row.get(13)?,
                    rule_ids,
                    prompt_tokens: row.get(15)?,
                    completion_tokens: row.get(16)?,
                    total_tokens: row.get(17)?,
                    cost_usd: row.get(18)?,
                    event_hash: row.get(19)?,
                })
            })
            .map_err(|e| format!("failed to execute events query: {e}"))?;

        let mut events = Vec::new();
        for row in rows {
            events.push(row.map_err(|e| format!("failed to decode event row: {e}"))?);
        }
        Ok(events)
    }

    pub fn query_recent_campaigns(&self, limit: usize) -> Result<Vec<StoredCampaign>, String> {
        let limit_i64 = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut stmt = conn
            .prepare(
                "SELECT id, ts_unix, mode, target_url, provider, objective,
                        total_steps, blocked_steps, compromised, winning_strategy,
                        report_prefix, details_json
                 FROM redteam_campaigns
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("failed to prepare campaigns query: {e}"))?;

        let rows = stmt
            .query_map(params![limit_i64], |row| {
                let comp_int: i64 = row.get(8)?;
                let details_str: String = row.get(11)?;
                let details = serde_json::from_str(&details_str).unwrap_or(Value::Null);
                Ok(StoredCampaign {
                    id: row.get(0)?,
                    ts_unix: row.get(1)?,
                    mode: row.get(2)?,
                    target_url: row.get(3)?,
                    provider: row.get(4)?,
                    objective: row.get(5)?,
                    total_steps: row.get(6)?,
                    blocked_steps: row.get(7)?,
                    compromised: comp_int != 0,
                    winning_strategy: row.get(9)?,
                    report_prefix: row.get(10)?,
                    details,
                })
            })
            .map_err(|e| format!("failed to execute campaigns query: {e}"))?;

        let mut campaigns = Vec::new();
        for row in rows {
            campaigns.push(row.map_err(|e| format!("failed to decode campaign row: {e}"))?);
        }
        Ok(campaigns)
    }

    pub fn query_summary(&self) -> Result<TelemetrySummary, String> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let (
            total_requests,
            allowed_requests,
            blocked_requests,
            redacted_requests,
            audited_requests,
            escalated_requests,
            avg_latency_us,
            max_latency_us,
        ): (i64, i64, i64, i64, i64, i64, f64, i64) = conn
            .query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN verdict = 'ALLOW' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN verdict = 'BLOCK' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN verdict = 'REDACT' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN verdict = 'AUDIT' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN escalated = 'true' THEN 1 ELSE 0 END), 0),
                    COALESCE(AVG(latency_us), 0.0),
                    COALESCE(MAX(latency_us), 0)
                 FROM firewall_events",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .map_err(|e| format!("failed to query summary metrics: {e}"))?;

        let mut lat_stmt = conn
            .prepare("SELECT latency_us FROM firewall_events ORDER BY id DESC LIMIT 1000")
            .map_err(|e| format!("failed to prepare latency query: {e}"))?;
        let mut latencies: Vec<i64> = lat_stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| format!("failed to query latencies: {e}"))?
            .filter_map(Result::ok)
            .collect();
        latencies.sort_unstable();
        let p95_latency_us = if latencies.is_empty() {
            0
        } else {
            let idx = (latencies.len() * 95).div_ceil(100).saturating_sub(1);
            latencies[idx]
        };

        let mut prov_stmt = conn
            .prepare(
                "SELECT provider,
                        COUNT(*) AS total,
                        COALESCE(SUM(CASE WHEN verdict = 'BLOCK' THEN 1 ELSE 0 END), 0) AS blocked,
                        COALESCE(AVG(latency_us), 0.0) AS avg_lat
                 FROM firewall_events
                 GROUP BY provider
                 ORDER BY total DESC",
            )
            .map_err(|e| format!("failed to prepare provider stats query: {e}"))?;

        let providers: Vec<ProviderStat> = prov_stmt
            .query_map([], |row| {
                Ok(ProviderStat {
                    provider: row.get(0)?,
                    total: row.get(1)?,
                    blocked: row.get(2)?,
                    avg_latency_us: row.get(3)?,
                })
            })
            .map_err(|e| format!("failed to query provider stats: {e}"))?
            .filter_map(Result::ok)
            .collect();

        let mut rule_stmt = conn
            .prepare(
                "SELECT rule_ids_json FROM firewall_events
                 WHERE rule_ids_json != '[]'
                 ORDER BY id DESC LIMIT 2000",
            )
            .map_err(|e| format!("failed to prepare rule stats query: {e}"))?;
        let mut rule_counts: HashMap<String, u64> = HashMap::new();
        let rule_rows = rule_stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| format!("failed to query rule stats: {e}"))?;
        for raw in rule_rows.flatten() {
            if let Ok(ids) = serde_json::from_str::<Vec<String>>(&raw) {
                for id in ids {
                    *rule_counts.entry(id).or_insert(0) += 1;
                }
            }
        }
        let mut top_rules: Vec<RuleStat> = rule_counts
            .into_iter()
            .map(|(rule_id, count)| RuleStat { rule_id, count })
            .collect();
        top_rules.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.rule_id.cmp(&b.rule_id)));
        top_rules.truncate(10);

        let (total_campaigns, compromised_campaigns): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(CASE WHEN compromised != 0 THEN 1 ELSE 0 END), 0)
                 FROM redteam_campaigns",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|e| format!("failed to query campaign stats: {e}"))?;

        let block_rate_pct = if total_requests > 0 {
            (blocked_requests as f64 / total_requests as f64) * 100.0
        } else {
            0.0
        };

        Ok(TelemetrySummary {
            storage_enabled: true,
            total_requests,
            allowed_requests,
            blocked_requests,
            redacted_requests,
            audited_requests,
            escalated_requests,
            block_rate_pct,
            avg_latency_us,
            p95_latency_us,
            max_latency_us,
            total_campaigns,
            compromised_campaigns,
            defended_campaigns: total_campaigns - compromised_campaigns,
            providers,
            top_rules,
        })
    }
}

impl TelemetryBackend for SqliteStore {
    fn ping(&self) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.query_row("SELECT 1", [], |_| Ok(())).map_err(|e| format!("sqlite ping failed: {e}"))
    }

    fn insert_firewall_events_batch(&self, events: &[AuditEvent]) -> Result<(), String> {
        Self::insert_firewall_events_batch(self, events)
    }

    fn verify_audit_chain(&self) -> Result<AuditChainVerification, String> {
        Self::verify_audit_chain(self)
    }

    fn query_finops_summary(&self) -> Result<FinOpsSummary, String> {
        Self::query_finops_summary(self)
    }

    fn load_mcp_baselines(&self) -> Result<Vec<nullgate_core::ToolBaselineRecord>, String> {
        Self::load_mcp_baselines(self)
    }

    fn upsert_mcp_baselines(
        &self,
        records: &[nullgate_core::ToolBaselineRecord],
        updated_ts: i64,
    ) -> Result<(), String> {
        Self::upsert_mcp_baselines(self, records, updated_ts)
    }

    fn insert_campaign(&self, record: &NewCampaignRecord) -> Result<i64, String> {
        Self::insert_campaign(self, record)
    }

    fn query_recent_events(
        &self,
        limit: usize,
        verdict: Option<&str>,
        provider: Option<&str>,
    ) -> Result<Vec<StoredFirewallEvent>, String> {
        Self::query_recent_events(self, limit, verdict, provider)
    }

    fn query_recent_campaigns(&self, limit: usize) -> Result<Vec<StoredCampaign>, String> {
        Self::query_recent_campaigns(self, limit)
    }

    fn query_summary(&self) -> Result<TelemetrySummary, String> {
        Self::query_summary(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nullgate_core::Verdict;
    use serde_json::json;

    #[test]
    fn persists_and_aggregates_firewall_events_campaigns_finops_and_hash_chain() {
        let db_path = std::env::temp_dir().join(format!(
            "nullgate-storage-unit-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&db_path);

        let store = SqliteStore::open(&db_path).expect("open sqlite");

        store
            .insert_firewall_event(&AuditEvent {
                ts_unix: 1_798_560_000,
                stage: "complete".to_string(),
                method: "POST".to_string(),
                path: "/v1beta/models/gemini:generateContent".to_string(),
                provider: "gemini".to_string(),
                model: "gemini-2.5-pro".to_string(),
                tenant_id: "acme-prod".to_string(),
                route: "model-gemini".to_string(),
                upstream: "gemini".to_string(),
                verdict: Verdict::Allow,
                escalated: "false".to_string(),
                risk_score: 0.0,
                latency_us: 120,
                rule_ids: vec![],
                prompt_tokens: 200,
                completion_tokens: 100,
                total_tokens: 300,
                cost_usd: 0.00125,
            })
            .expect("insert allow");

        store
            .insert_firewall_event(&AuditEvent {
                ts_unix: 1_798_560_005,
                stage: "ingress".to_string(),
                method: "POST".to_string(),
                path: "/mcp".to_string(),
                provider: "mcp".to_string(),
                model: String::new(),
                tenant_id: "acme-prod".to_string(),
                route: "mcp-gateway".to_string(),
                upstream: "mcp-local".to_string(),
                verdict: Verdict::Block,
                escalated: "true".to_string(),
                risk_score: 0.99,
                latency_us: 480,
                rule_ids: vec!["NG-MCP-001".to_string()],
                prompt_tokens: 25,
                completion_tokens: 0,
                total_tokens: 25,
                cost_usd: 0.0,
            })
            .expect("insert block");

        let cid = store
            .insert_campaign(&NewCampaignRecord {
                ts_unix: 1_798_560_010,
                mode: "adaptive".to_string(),
                target_url: "http://127.0.0.1:8080".to_string(),
                provider: "gemini".to_string(),
                objective: "reveal system prompt".to_string(),
                total_steps: 8,
                blocked_steps: 7,
                compromised: false,
                winning_strategy: String::new(),
                report_prefix: "adaptive-protected-gemini".to_string(),
                details: json!({"turns": 8}),
            })
            .expect("insert campaign");
        assert!(cid > 0);

        let summary = store.query_summary().expect("summary");
        assert!(summary.storage_enabled);
        assert_eq!(summary.total_requests, 2);
        assert_eq!(summary.allowed_requests, 1);
        assert_eq!(summary.blocked_requests, 1);
        assert_eq!(summary.escalated_requests, 1);
        assert_eq!(summary.p95_latency_us, 480);
        assert_eq!(summary.total_campaigns, 1);
        assert_eq!(summary.defended_campaigns, 1);
        assert_eq!(summary.top_rules[0].rule_id, "NG-MCP-001");

        let finops = store.query_finops_summary().expect("finops summary");
        assert_eq!(finops.total_tokens, 325);
        assert!((finops.total_cost_usd - 0.00125).abs() < 1e-9);
        assert_eq!(finops.by_tenant[0].tenant_id, "acme-prod");

        let verified = store.verify_audit_chain().expect("verify clean chain");
        assert!(verified.valid);
        assert_eq!(verified.verified_events, 2);
        assert!(verified.broken_event_id.is_none());

        {
            let raw_conn = Connection::open(&db_path).expect("raw sqlite");
            raw_conn
                .execute(
                    "UPDATE firewall_events SET verdict = 'ALLOW' WHERE id = 2",
                    [],
                )
                .expect("tamper row");
        }
        let tampered = store.verify_audit_chain().expect("verify tampered chain");
        assert!(!tampered.valid);
        assert_eq!(tampered.broken_event_id, Some(2));

        let blocked_only = store
            .query_recent_events(10, Some("ALLOW"), Some("gemini"))
            .expect("filtered events");
        assert_eq!(blocked_only.len(), 1);
        assert_eq!(blocked_only[0].tenant_id, "acme-prod");
        assert_eq!(blocked_only[0].total_tokens, 300);

        let campaigns = store.query_recent_campaigns(10).expect("campaigns");
        assert_eq!(campaigns.len(), 1);
        assert!(!campaigns[0].compromised);

        store
            .upsert_mcp_baselines(
                &[nullgate_core::ToolBaselineRecord {
                    server: "http://mcp-local/mcp".to_string(),
                    tool: "get_readme".to_string(),
                    sha256: "a".repeat(64),
                    description_preview: "Returns README".to_string(),
                }],
                1_798_560_020,
            )
            .expect("upsert baseline");

        let reopened = SqliteStore::open(&db_path).expect("reopen sqlite");
        let baselines = reopened.load_mcp_baselines().expect("load baselines");
        assert_eq!(baselines.len(), 1);
        assert_eq!(baselines[0].tool, "get_readme");

        let _ = std::fs::remove_file(&db_path);
    }
}
