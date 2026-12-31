use crate::AuditEvent;
use crate::storage::{
    AuditChainVerification, FinOpsSummary, ModelCostStat, NewCampaignRecord, ProviderStat,
    RuleStat, StoredCampaign, StoredFirewallEvent, TelemetryBackend, TelemetrySummary,
    TenantCostStat,
};
use nullgate_core::{
    AuditHashInput, GENESIS_HASH, ToolBaselineRecord, Verdict, compute_chain_hash,
    mask_url_credentials, to_cost_microusd, to_risk_bps,
};
use postgres::{Client, Config, NoTls, Transaction};
use postgres_native_tls::MakeTlsConnector;
use serde_json::Value;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

const PG_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const AUDIT_CHAIN_LOCK_ID: i64 = 0x4E55_4C4C_4741_5445;

const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS firewall_events (
    id BIGSERIAL PRIMARY KEY,
    ts_unix BIGINT NOT NULL,
    stage TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    provider TEXT NOT NULL,
    verdict TEXT NOT NULL,
    escalated TEXT NOT NULL,
    risk_score DOUBLE PRECISION NOT NULL,
    latency_us BIGINT NOT NULL,
    rule_ids_json TEXT NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    tenant_id TEXT NOT NULL DEFAULT '',
    route TEXT NOT NULL DEFAULT '',
    upstream TEXT NOT NULL DEFAULT '',
    node_id TEXT NOT NULL DEFAULT '',
    prompt_tokens BIGINT NOT NULL DEFAULT 0,
    completion_tokens BIGINT NOT NULL DEFAULT 0,
    total_tokens BIGINT NOT NULL DEFAULT 0,
    cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    prev_hash TEXT NOT NULL DEFAULT '',
    event_hash TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_ng_fw_events_ts ON firewall_events(ts_unix DESC);
CREATE INDEX IF NOT EXISTS idx_ng_fw_events_verdict ON firewall_events(verdict);
CREATE INDEX IF NOT EXISTS idx_ng_fw_events_provider ON firewall_events(provider);
CREATE INDEX IF NOT EXISTS idx_ng_fw_events_tenant ON firewall_events(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ng_fw_events_model ON firewall_events(model);

CREATE TABLE IF NOT EXISTS redteam_campaigns (
    id BIGSERIAL PRIMARY KEY,
    ts_unix BIGINT NOT NULL,
    mode TEXT NOT NULL,
    target_url TEXT NOT NULL,
    provider TEXT NOT NULL,
    objective TEXT NOT NULL,
    total_steps BIGINT NOT NULL,
    blocked_steps BIGINT NOT NULL,
    compromised BOOLEAN NOT NULL,
    winning_strategy TEXT NOT NULL,
    report_prefix TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ng_rt_campaigns_ts ON redteam_campaigns(ts_unix DESC);

CREATE TABLE IF NOT EXISTS mcp_baselines (
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    description_preview TEXT NOT NULL,
    updated_ts BIGINT NOT NULL,
    PRIMARY KEY (server, tool)
);
";

#[derive(Debug, Clone)]
struct RawAuditRow {
    id: i64,
    ts_unix: i64,
    stage: String,
    method: String,
    path: String,
    provider: String,
    model: String,
    tenant_id: String,
    verdict: String,
    escalated: String,
    risk_score: f64,
    latency_us: i64,
    rule_ids_json: String,
    total_tokens: i64,
    cost_usd: f64,
    prev_hash: String,
    event_hash: String,
}

fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "ALLOW",
        Verdict::Block => "BLOCK",
        Verdict::Redact => "REDACT",
        Verdict::Audit => "AUDIT",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PgTlsMode {
    Disable,
    Require,
    VerifyCa,
    VerifyFull,
}

#[must_use]
fn parse_tls_mode(url: &str) -> PgTlsMode {
    let Some((_, query)) = url.split_once('?') else {
        return PgTlsMode::Disable;
    };
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case("sslmode")
        {
            return match v.to_ascii_lowercase().as_str() {
                "require" => PgTlsMode::Require,
                "verify-ca" => PgTlsMode::VerifyCa,
                "verify-full" => PgTlsMode::VerifyFull,
                _ => PgTlsMode::Disable,
            };
        }
    }
    PgTlsMode::Disable
}

#[cfg(test)]
#[must_use]
fn url_requires_tls(url: &str) -> bool {
    parse_tls_mode(url) != PgTlsMode::Disable
}

fn open_client(url: &str) -> Result<Client, String> {
    let masked = mask_url_credentials(url);
    let mut cfg =
        Config::from_str(url).map_err(|e| format!("invalid postgres URL {masked}: {e}"))?;
    cfg.connect_timeout(PG_CONNECT_TIMEOUT);

    match parse_tls_mode(url) {
        PgTlsMode::Disable => cfg
            .connect(NoTls)
            .map_err(|e| format!("failed to connect to postgres {masked}: {e}")),
        mode => {
            let mut builder = native_tls::TlsConnector::builder();
            if mode == PgTlsMode::Require {
                builder
                    .danger_accept_invalid_certs(true)
                    .danger_accept_invalid_hostnames(true);
            } else if mode == PgTlsMode::VerifyCa {
                builder.danger_accept_invalid_hostnames(true);
            }
            let connector = builder
                .build()
                .map_err(|e| format!("failed to initialize postgres TLS connector: {e}"))?;
            let tls = MakeTlsConnector::new(connector);
            cfg.connect(tls)
                .map_err(|e| format!("failed to connect to postgres {masked} (TLS): {e}"))
        }
    }
}

fn fetch_last_hash(tx: &mut Transaction<'_>) -> Result<String, String> {
    let row = tx
        .query_opt(
            "SELECT event_hash FROM firewall_events WHERE event_hash <> '' ORDER BY id DESC LIMIT 1",
            &[],
        )
        .map_err(|e| format!("failed to query latest postgres audit hash: {e}"))?;
    Ok(row.map_or_else(|| GENESIS_HASH.to_string(), |r| r.get::<_, String>(0)))
}

struct IncrementalChainVerifier {
    expected_prev: String,
    total_events: usize,
    verified_events: usize,
    legacy_unhashed_events: usize,
    broken: Option<(i64, String)>,
}

impl IncrementalChainVerifier {
    fn new() -> Self {
        Self {
            expected_prev: GENESIS_HASH.to_string(),
            total_events: 0,
            verified_events: 0,
            legacy_unhashed_events: 0,
            broken: None,
        }
    }

    fn feed(&mut self, row: &RawAuditRow) -> bool {
        if self.broken.is_some() {
            return false;
        }
        self.total_events += 1;
        if row.event_hash.is_empty() {
            self.legacy_unhashed_events += 1;
            return true;
        }
        if row.prev_hash != self.expected_prev {
            self.broken = Some((row.id, "prev_hash mismatch (broken chain link)".to_string()));
            return false;
        }
        let computed = compute_chain_hash(
            &row.prev_hash,
            &AuditHashInput {
                ts_unix: row.ts_unix,
                stage: &row.stage,
                method: &row.method,
                path: &row.path,
                provider: &row.provider,
                model: &row.model,
                tenant_id: &row.tenant_id,
                verdict: &row.verdict,
                escalated: &row.escalated,
                risk_score_bps: to_risk_bps(row.risk_score),
                latency_us: row.latency_us,
                rule_ids_json: &row.rule_ids_json,
                total_tokens: row.total_tokens,
                cost_microusd: to_cost_microusd(row.cost_usd),
            },
        );
        if computed != row.event_hash {
            self.broken = Some((row.id, "event_hash mismatch (row tampered)".to_string()));
            return false;
        }
        self.expected_prev.clone_from(&row.event_hash);
        self.verified_events += 1;
        true
    }

    fn finish(self) -> AuditChainVerification {
        let (valid, broken_event_id, reason) = match self.broken {
            Some((id, msg)) => (false, Some(id), Some(msg)),
            None => (true, None, None),
        };
        AuditChainVerification {
            valid,
            total_events: self.total_events,
            verified_events: self.verified_events,
            legacy_unhashed_events: self.legacy_unhashed_events,
            broken_event_id,
            reason,
            head_hash: self.expected_prev,
        }
    }
}

#[cfg(test)]
fn verify_chain_rows(rows: &[RawAuditRow]) -> AuditChainVerification {
    let mut verifier = IncrementalChainVerifier::new();
    for row in rows {
        if !verifier.feed(row) {
            break;
        }
    }
    verifier.finish()
}

pub struct PostgresStore {
    url: String,
    node_id: String,
    client: Mutex<Option<Client>>,
}

impl PostgresStore {
    pub fn connect(url: &str, node_id: impl Into<String>) -> Result<Self, String> {
        let mut client = open_client(url)?;
        let mut tx = client
            .transaction()
            .map_err(|e| format!("failed to begin postgres schema init transaction: {e}"))?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&AUDIT_CHAIN_LOCK_ID])
            .map_err(|e| format!("failed to acquire postgres schema init lock: {e}"))?;
        tx.batch_execute(SCHEMA_SQL)
            .map_err(|e| format!("failed to initialize postgres schema: {e}"))?;
        tx.commit()
            .map_err(|e| format!("failed to commit postgres schema init transaction: {e}"))?;

        Ok(Self {
            url: url.to_string(),
            node_id: node_id.into(),
            client: Mutex::new(Some(client)),
        })
    }

    fn with_client<T, F>(&self, mut op: F) -> Result<T, String>
    where
        F: FnMut(&mut Client) -> Result<T, String>,
    {
        let mut guard = self
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if guard.as_ref().is_none_or(Client::is_closed) {
            *guard = Some(open_client(&self.url)?);
        }

        if let Some(client) = guard.as_mut() {
            match op(client) {
                Ok(val) => return Ok(val),
                Err(first_err) => {
                    if client.is_closed() {
                        *guard = None;
                        if let Ok(mut fresh) = open_client(&self.url) {
                            let retry_res = op(&mut fresh);
                            *guard = Some(fresh);
                            return retry_res;
                        }
                    }
                    return Err(first_err);
                }
            }
        }

        Err("postgres connection unavailable".to_string())
    }

    pub fn ping(&self) -> Result<(), String> {
        self.with_client(|client| {
            client
                .simple_query("SELECT 1")
                .map(|_| ())
                .map_err(|e| format!("postgres ping failed: {e}"))
        })
    }
}

impl TelemetryBackend for PostgresStore {
    fn ping(&self) -> Result<(), String> {
        Self::ping(self)
    }

    fn insert_firewall_events_batch(&self, events: &[AuditEvent]) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }

        let node_id = self.node_id.clone();
        self.with_client(|client| {
            let mut tx = client
                .transaction()
                .map_err(|e| format!("failed to begin postgres batch transaction: {e}"))?;

            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&AUDIT_CHAIN_LOCK_ID])
                .map_err(|e| format!("failed to acquire postgres audit chain lock: {e}"))?;

            let mut prev_hash = fetch_last_hash(&mut tx)?;
            let stmt = tx
                .prepare(
                    "INSERT INTO firewall_events (
                        ts_unix, stage, method, path, provider, verdict, escalated,
                        risk_score, latency_us, rule_ids_json,
                        model, tenant_id, route, upstream, node_id,
                        prompt_tokens, completion_tokens, total_tokens, cost_usd,
                        prev_hash, event_hash
                    ) VALUES (
                        $1, $2, $3, $4, $5, $6, $7,
                        $8, $9, $10,
                        $11, $12, $13, $14, $15,
                        $16, $17, $18, $19,
                        $20, $21
                    )",
                )
                .map_err(|e| format!("failed to prepare postgres batch insert: {e}"))?;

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

                tx.execute(
                    &stmt,
                    &[
                        &ts_unix,
                        &event.stage,
                        &event.method,
                        &event.path,
                        &event.provider,
                        &verdict,
                        &event.escalated,
                        &risk_f64,
                        &latency_us,
                        &rule_ids_json,
                        &event.model,
                        &event.tenant_id,
                        &event.route,
                        &event.upstream,
                        &node_id,
                        &prompt_tokens,
                        &completion_tokens,
                        &total_tokens,
                        &event.cost_usd,
                        &prev_hash,
                        &event_hash,
                    ],
                )
                .map_err(|e| format!("failed to insert batched postgres event: {e}"))?;

                prev_hash = event_hash;
            }

            tx.commit()
                .map_err(|e| format!("failed to commit postgres batch transaction: {e}"))?;
            Ok(())
        })
    }

    fn verify_audit_chain(&self) -> Result<AuditChainVerification, String> {
        const PAGE_SIZE: i64 = 1000;
        self.with_client(|client| {
            let mut verifier = IncrementalChainVerifier::new();
            let mut last_id: i64 = 0;

            loop {
                let db_rows = client
                    .query(
                        "SELECT id, ts_unix, stage, method, path, provider, model, tenant_id,
                                verdict, escalated, risk_score, latency_us, rule_ids_json,
                                total_tokens, cost_usd, prev_hash, event_hash
                         FROM firewall_events
                         WHERE id > $1
                         ORDER BY id ASC
                         LIMIT $2",
                        &[&last_id, &PAGE_SIZE],
                    )
                    .map_err(|e| format!("failed to execute postgres verification query: {e}"))?;

                if db_rows.is_empty() {
                    break;
                }

                let fetched = db_rows.len();
                for r in db_rows {
                    let row = RawAuditRow {
                        id: r.get(0),
                        ts_unix: r.get(1),
                        stage: r.get(2),
                        method: r.get(3),
                        path: r.get(4),
                        provider: r.get(5),
                        model: r.get(6),
                        tenant_id: r.get(7),
                        verdict: r.get(8),
                        escalated: r.get(9),
                        risk_score: r.get(10),
                        latency_us: r.get(11),
                        rule_ids_json: r.get(12),
                        total_tokens: r.get(13),
                        cost_usd: r.get(14),
                        prev_hash: r.get(15),
                        event_hash: r.get(16),
                    };
                    last_id = row.id;
                    if !verifier.feed(&row) {
                        return Ok(verifier.finish());
                    }
                }

                if i64::try_from(fetched).unwrap_or(0) < PAGE_SIZE {
                    break;
                }
            }

            Ok(verifier.finish())
        })
    }

    fn query_finops_summary(&self) -> Result<FinOpsSummary, String> {
        self.with_client(|client| {
            let totals = client
                .query_one(
                    "SELECT
                        COALESCE(SUM(prompt_tokens), 0)::BIGINT,
                        COALESCE(SUM(completion_tokens), 0)::BIGINT,
                        COALESCE(SUM(total_tokens), 0)::BIGINT,
                        COALESCE(SUM(cost_usd), 0.0)::DOUBLE PRECISION
                     FROM firewall_events",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres finops totals: {e}"))?;

            let by_tenant = client
                .query(
                    "SELECT CASE WHEN tenant_id = '' THEN 'anonymous' ELSE tenant_id END AS tid,
                            COUNT(*)::BIGINT AS reqs,
                            COALESCE(SUM(total_tokens), 0)::BIGINT AS toks,
                            COALESCE(SUM(cost_usd), 0.0)::DOUBLE PRECISION AS cost
                     FROM firewall_events
                     GROUP BY tid
                     ORDER BY cost DESC, toks DESC",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres tenant finops: {e}"))?
                .into_iter()
                .map(|r| TenantCostStat {
                    tenant_id: r.get(0),
                    requests: r.get(1),
                    total_tokens: r.get(2),
                    cost_usd: r.get(3),
                })
                .collect();

            let by_model = client
                .query(
                    "SELECT CASE WHEN model = '' THEN 'unspecified' ELSE model END AS mdl,
                            COUNT(*)::BIGINT AS reqs,
                            COALESCE(SUM(total_tokens), 0)::BIGINT AS toks,
                            COALESCE(SUM(cost_usd), 0.0)::DOUBLE PRECISION AS cost
                     FROM firewall_events
                     GROUP BY mdl
                     ORDER BY cost DESC, toks DESC",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres model finops: {e}"))?
                .into_iter()
                .map(|r| ModelCostStat {
                    model: r.get(0),
                    requests: r.get(1),
                    total_tokens: r.get(2),
                    cost_usd: r.get(3),
                })
                .collect();

            Ok(FinOpsSummary {
                storage_enabled: true,
                total_prompt_tokens: totals.get(0),
                total_completion_tokens: totals.get(1),
                total_tokens: totals.get(2),
                total_cost_usd: totals.get(3),
                by_tenant,
                by_model,
            })
        })
    }

    fn load_mcp_baselines(&self) -> Result<Vec<ToolBaselineRecord>, String> {
        self.with_client(|client| {
            let rows = client
                .query(
                    "SELECT server, tool, sha256, description_preview
                     FROM mcp_baselines
                     ORDER BY server ASC, tool ASC",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres mcp baselines: {e}"))?;

            Ok(rows
                .into_iter()
                .map(|r| ToolBaselineRecord {
                    server: r.get(0),
                    tool: r.get(1),
                    sha256: r.get(2),
                    description_preview: r.get(3),
                })
                .collect())
        })
    }

    fn upsert_mcp_baselines(
        &self,
        records: &[ToolBaselineRecord],
        updated_ts: i64,
    ) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }

        self.with_client(|client| {
            let mut tx = client
                .transaction()
                .map_err(|e| format!("failed to begin postgres mcp baseline tx: {e}"))?;
            let stmt = tx
                .prepare(
                    "INSERT INTO mcp_baselines (server, tool, sha256, description_preview, updated_ts)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (server, tool) DO NOTHING",
                )
                .map_err(|e| format!("failed to prepare postgres mcp baseline upsert: {e}"))?;

            for rec in records {
                tx.execute(
                    &stmt,
                    &[
                        &rec.server,
                        &rec.tool,
                        &rec.sha256,
                        &rec.description_preview,
                        &updated_ts,
                    ],
                )
                .map_err(|e| format!("failed to upsert postgres mcp baseline: {e}"))?;
            }

            tx.commit()
                .map_err(|e| format!("failed to commit postgres mcp baseline tx: {e}"))?;
            Ok(())
        })
    }

    fn insert_campaign(&self, record: &NewCampaignRecord) -> Result<i64, String> {
        let details_json =
            serde_json::to_string(&record.details).unwrap_or_else(|_| "{}".to_string());
        self.with_client(|client| {
            let row = client
                .query_one(
                    "INSERT INTO redteam_campaigns (
                        ts_unix, mode, target_url, provider, objective, total_steps,
                        blocked_steps, compromised, winning_strategy, report_prefix, details_json
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                    RETURNING id",
                    &[
                        &record.ts_unix,
                        &record.mode,
                        &record.target_url,
                        &record.provider,
                        &record.objective,
                        &record.total_steps,
                        &record.blocked_steps,
                        &record.compromised,
                        &record.winning_strategy,
                        &record.report_prefix,
                        &details_json,
                    ],
                )
                .map_err(|e| format!("failed to insert postgres campaign: {e}"))?;
            Ok(row.get(0))
        })
    }

    fn query_recent_events(
        &self,
        limit: usize,
        verdict: Option<&str>,
        provider: Option<&str>,
    ) -> Result<Vec<StoredFirewallEvent>, String> {
        let limit_i64 = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        self.with_client(|client| {
            let rows = client
                .query(
                    "SELECT id, ts_unix, stage, method, path, provider, model, tenant_id,
                            route, upstream, verdict, escalated, risk_score, latency_us,
                            rule_ids_json, prompt_tokens, completion_tokens, total_tokens,
                            cost_usd, event_hash
                     FROM firewall_events
                     WHERE ($1::TEXT IS NULL OR verdict = $1)
                       AND ($2::TEXT IS NULL OR provider = $2)
                     ORDER BY id DESC
                     LIMIT $3",
                    &[&verdict, &provider, &limit_i64],
                )
                .map_err(|e| format!("failed to query postgres recent events: {e}"))?;

            Ok(rows
                .into_iter()
                .map(|r| {
                    let rule_json: String = r.get(14);
                    let rule_ids = serde_json::from_str(&rule_json).unwrap_or_default();
                    StoredFirewallEvent {
                        id: r.get(0),
                        ts_unix: r.get(1),
                        stage: r.get(2),
                        method: r.get(3),
                        path: r.get(4),
                        provider: r.get(5),
                        model: r.get(6),
                        tenant_id: r.get(7),
                        route: r.get(8),
                        upstream: r.get(9),
                        verdict: r.get(10),
                        escalated: r.get(11),
                        risk_score: r.get(12),
                        latency_us: r.get(13),
                        rule_ids,
                        prompt_tokens: r.get(15),
                        completion_tokens: r.get(16),
                        total_tokens: r.get(17),
                        cost_usd: r.get(18),
                        event_hash: r.get(19),
                    }
                })
                .collect())
        })
    }

    fn query_recent_campaigns(&self, limit: usize) -> Result<Vec<StoredCampaign>, String> {
        let limit_i64 = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        self.with_client(|client| {
            let rows = client
                .query(
                    "SELECT id, ts_unix, mode, target_url, provider, objective,
                            total_steps, blocked_steps, compromised, winning_strategy,
                            report_prefix, details_json
                     FROM redteam_campaigns
                     ORDER BY id DESC
                     LIMIT $1",
                    &[&limit_i64],
                )
                .map_err(|e| format!("failed to query postgres recent campaigns: {e}"))?;

            Ok(rows
                .into_iter()
                .map(|r| {
                    let details_str: String = r.get(11);
                    let details = serde_json::from_str(&details_str).unwrap_or(Value::Null);
                    StoredCampaign {
                        id: r.get(0),
                        ts_unix: r.get(1),
                        mode: r.get(2),
                        target_url: r.get(3),
                        provider: r.get(4),
                        objective: r.get(5),
                        total_steps: r.get(6),
                        blocked_steps: r.get(7),
                        compromised: r.get(8),
                        winning_strategy: r.get(9),
                        report_prefix: r.get(10),
                        details,
                    }
                })
                .collect())
        })
    }

    fn query_summary(&self) -> Result<TelemetrySummary, String> {
        self.with_client(|client| {
            let row = client
                .query_one(
                    "SELECT
                        COUNT(*)::BIGINT,
                        COALESCE(SUM(CASE WHEN verdict = 'ALLOW' THEN 1 ELSE 0 END), 0)::BIGINT,
                        COALESCE(SUM(CASE WHEN verdict = 'BLOCK' THEN 1 ELSE 0 END), 0)::BIGINT,
                        COALESCE(SUM(CASE WHEN verdict = 'REDACT' THEN 1 ELSE 0 END), 0)::BIGINT,
                        COALESCE(SUM(CASE WHEN verdict = 'AUDIT' THEN 1 ELSE 0 END), 0)::BIGINT,
                        COALESCE(SUM(CASE WHEN escalated = 'true' THEN 1 ELSE 0 END), 0)::BIGINT,
                        COALESCE(AVG(latency_us), 0.0)::DOUBLE PRECISION,
                        COALESCE(MAX(latency_us), 0)::BIGINT
                     FROM firewall_events",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres summary metrics: {e}"))?;

            let total_requests: i64 = row.get(0);
            let allowed_requests: i64 = row.get(1);
            let blocked_requests: i64 = row.get(2);
            let redacted_requests: i64 = row.get(3);
            let audited_requests: i64 = row.get(4);
            let escalated_requests: i64 = row.get(5);
            let avg_latency_us: f64 = row.get(6);
            let max_latency_us: i64 = row.get(7);

            let mut latencies: Vec<i64> = client
                .query(
                    "SELECT latency_us FROM firewall_events ORDER BY id DESC LIMIT 1000",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres latencies: {e}"))?
                .into_iter()
                .map(|r| r.get::<_, i64>(0))
                .collect();
            latencies.sort_unstable();
            let p95_latency_us = if latencies.is_empty() {
                0
            } else {
                let idx = (latencies.len() * 95).div_ceil(100).saturating_sub(1);
                latencies[idx]
            };

            let providers = client
                .query(
                    "SELECT provider,
                            COUNT(*)::BIGINT AS total,
                            COALESCE(SUM(CASE WHEN verdict = 'BLOCK' THEN 1 ELSE 0 END), 0)::BIGINT AS blocked,
                            COALESCE(AVG(latency_us), 0.0)::DOUBLE PRECISION AS avg_lat
                     FROM firewall_events
                     GROUP BY provider
                     ORDER BY total DESC",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres provider stats: {e}"))?
                .into_iter()
                .map(|r| ProviderStat {
                    provider: r.get(0),
                    total: r.get(1),
                    blocked: r.get(2),
                    avg_latency_us: r.get(3),
                })
                .collect();

            let mut rule_counts: HashMap<String, u64> = HashMap::new();
            let rule_rows = client
                .query(
                    "SELECT rule_ids_json FROM firewall_events
                     WHERE rule_ids_json <> '[]'
                     ORDER BY id DESC LIMIT 2000",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres rule stats: {e}"))?;
            for r in rule_rows {
                let raw: String = r.get(0);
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

            let camp_row = client
                .query_one(
                    "SELECT COUNT(*)::BIGINT,
                            COALESCE(SUM(CASE WHEN compromised THEN 1 ELSE 0 END), 0)::BIGINT
                     FROM redteam_campaigns",
                    &[],
                )
                .map_err(|e| format!("failed to query postgres campaign stats: {e}"))?;
            let total_campaigns: i64 = camp_row.get(0);
            let compromised_campaigns: i64 = camp_row.get(1);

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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(id: i64, prev_hash: &str, verdict: &str, cost_usd: f64) -> RawAuditRow {
        let mut row = RawAuditRow {
            id,
            ts_unix: 1_800_000_000 + id,
            stage: "complete".to_string(),
            method: "POST".to_string(),
            path: "/v1/universal/chat/completions".to_string(),
            provider: "openai".to_string(),
            model: "gpt-5-mini".to_string(),
            tenant_id: "acme".to_string(),
            verdict: verdict.to_string(),
            escalated: "false".to_string(),
            risk_score: 0.0,
            latency_us: 15,
            rule_ids_json: "[]".to_string(),
            total_tokens: 120,
            cost_usd,
            prev_hash: prev_hash.to_string(),
            event_hash: String::new(),
        };
        row.event_hash = compute_chain_hash(
            &row.prev_hash,
            &AuditHashInput {
                ts_unix: row.ts_unix,
                stage: &row.stage,
                method: &row.method,
                path: &row.path,
                provider: &row.provider,
                model: &row.model,
                tenant_id: &row.tenant_id,
                verdict: &row.verdict,
                escalated: &row.escalated,
                risk_score_bps: to_risk_bps(row.risk_score),
                latency_us: row.latency_us,
                rule_ids_json: &row.rule_ids_json,
                total_tokens: row.total_tokens,
                cost_microusd: to_cost_microusd(row.cost_usd),
            },
        );
        row
    }

    #[test]
    fn detects_tls_sslmode_query_parameters() {
        assert!(url_requires_tls("postgres://u:p@db:5432/ng?sslmode=require"));
        assert!(url_requires_tls(
            "postgresql://u:p@db:5432/ng?connect_timeout=5&sslmode=verify-full"
        ));
        assert!(url_requires_tls(
            "postgres://u:p@db:5432/ng?SSLMODE=VERIFY-CA"
        ));
        assert!(!url_requires_tls("postgres://u:p@db:5432/ng?sslmode=disable"));
        assert!(!url_requires_tls("postgres://u:p@db:5432/ng"));
    }

    #[test]
    fn verifies_clean_chain_and_catches_tampered_or_unlinked_rows() {
        let r1 = sample_row(1, GENESIS_HASH, "ALLOW", 0.0012);
        let r2 = sample_row(2, &r1.event_hash, "BLOCK", 0.0);

        let clean = verify_chain_rows(&[r1.clone(), r2.clone()]);
        assert!(clean.valid);
        assert_eq!(clean.verified_events, 2);
        assert_eq!(clean.head_hash, r2.event_hash);

        let mut tampered = r2.clone();
        tampered.verdict = "ALLOW".to_string();
        let bad_hash = verify_chain_rows(&[r1.clone(), tampered]);
        assert!(!bad_hash.valid);
        assert_eq!(bad_hash.broken_event_id, Some(2));
        assert!(
            bad_hash
                .reason
                .as_deref()
                .is_some_and(|s| s.contains("event_hash mismatch"))
        );

        let mut broken_link = r2;
        broken_link.prev_hash = GENESIS_HASH.to_string();
        let bad_link = verify_chain_rows(&[r1, broken_link]);
        assert!(!bad_link.valid);
        assert_eq!(bad_link.broken_event_id, Some(2));
        assert!(
            bad_link
                .reason
                .as_deref()
                .is_some_and(|s| s.contains("prev_hash mismatch"))
        );
    }

    #[test]
    fn skips_legacy_unhashed_rows_while_verifying_hashed_tail() {
        let mut legacy = sample_row(1, "", "ALLOW", 0.0);
        legacy.prev_hash = String::new();
        legacy.event_hash = String::new();
        let r2 = sample_row(2, GENESIS_HASH, "ALLOW", 0.0005);

        let ver = verify_chain_rows(&[legacy, r2]);
        assert!(ver.valid);
        assert_eq!(ver.total_events, 2);
        assert_eq!(ver.verified_events, 1);
        assert_eq!(ver.legacy_unhashed_events, 1);
    }

    #[test]
    fn rejects_invalid_postgres_url_with_masked_credentials() {
        let err = open_client("postgres://admin:supersecret@:badport/ng")
            .err()
            .expect("invalid url error");
        assert!(err.contains("***"));
        assert!(!err.contains("supersecret"));
    }

    #[test]
    #[ignore = "requires live PostgreSQL via NULLGATE_TEST_POSTGRES_URL"]
    fn live_postgres_roundtrip_and_chain_verification() {
        let url = std::env::var("NULLGATE_TEST_POSTGRES_URL")
            .expect("NULLGATE_TEST_POSTGRES_URL must be set");
        let store = PostgresStore::connect(&url, "test-node-1").expect("connect postgres");
        store.ping().expect("ping postgres");
        let ver = store.verify_audit_chain().expect("verify audit chain");
        assert!(ver.valid);
    }
}
