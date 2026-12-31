use nullgate_core::{
    BudgetDecision, BudgetStore, PolicyConfig, RateLimitDecision, RateLimitStore,
    SessionEvaluation, SessionGuard, SessionGuardConfig, SessionSnapshot, SessionStateData,
    SessionStore, Severity, TenantBudgetTracker, TenantRateLimiter, TenantSpendSnapshot,
    ThreatFinding, Verdict, to_cost_microusd,
};
use redis::{Client, Connection, Script};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::warn;

const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REDIS_IO_TIMEOUT: Duration = Duration::from_millis(800);

const RATE_LIMIT_LUA: &str = r"
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local member = ARGV[3]
local window_ms = 60000
redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry = 1
    if oldest[2] then
        local elapsed_ms = now_ms - tonumber(oldest[2])
        local rem_ms = window_ms - elapsed_ms
        if rem_ms > 0 then
            retry = math.ceil(rem_ms / 1000)
        end
    end
    return {0, 0, retry}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, 65000)
return {1, limit - count - 1, 0}
";

const BUDGET_RECORD_LUA: &str = r"
local key = KEYS[1]
local idx_key = KEYS[2]
local delta_micro = tonumber(ARGV[1])
local delta_tokens = tonumber(ARGV[2])
local tenant_id = ARGV[3]
redis.call('HINCRBY', key, 'cost_microusd', delta_micro)
redis.call('HINCRBY', key, 'tokens', delta_tokens)
redis.call('HINCRBY', key, 'requests', 1)
redis.call('EXPIRE', key, 172800)
redis.call('SADD', idx_key, tenant_id)
redis.call('EXPIRE', idx_key, 172800)
return 1
";


const SESSION_CAS_LUA: &str = r"
local key = KEYS[1]
local idx_key = KEYS[2]
local expected = ARGV[1]
local next_val = ARGV[2]
local ttl_secs = tonumber(ARGV[3])
local expires_ms = tonumber(ARGV[4])
local session_key = ARGV[5]
local current = redis.call('GET', key)
if (not current and expected == '') or (current == expected) then
    redis.call('SET', key, next_val, 'EX', ttl_secs)
    redis.call('ZADD', idx_key, expires_ms, session_key)
    return 1
end
return 0
";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn current_utc_day() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400)
}

pub struct RedisStateStore {
    client: Client,
    conn: Mutex<Option<Connection>>,
    key_prefix: String,
    fail_open: bool,
    seq: AtomicU64,
    fallback_rate_limiter: TenantRateLimiter,
    fallback_budget: TenantBudgetTracker,
    fallback_sessions: SessionGuard,
}

impl RedisStateStore {
    pub fn connect(
        redis_url: &str,
        key_prefix: String,
        fail_open: bool,
    ) -> Result<Self, String> {
        let client = Client::open(redis_url)
            .map_err(|e| format!("failed to parse redis connection url: {e}"))?;
        Ok(Self {
            client,
            conn: Mutex::new(None),
            key_prefix,
            fail_open,
            seq: AtomicU64::new(1),
            fallback_rate_limiter: TenantRateLimiter::new(),
            fallback_budget: TenantBudgetTracker::new(),
            fallback_sessions: SessionGuard::new(),
        })
    }

    fn open_conn(&self) -> Result<Connection, String> {
        let conn = self
            .client
            .get_connection_with_timeout(REDIS_CONNECT_TIMEOUT)
            .map_err(|e| format!("redis connect failed: {e}"))?;
        let _ = conn.set_read_timeout(Some(REDIS_IO_TIMEOUT));
        let _ = conn.set_write_timeout(Some(REDIS_IO_TIMEOUT));
        Ok(conn)
    }

    fn with_conn<T, F>(&self, mut op: F) -> Result<T, String>
    where
        F: FnMut(&mut Connection) -> redis::RedisResult<T>,
    {
        let mut guard = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if guard.is_none() {
            *guard = Some(self.open_conn()?);
        }

        if let Some(conn) = guard.as_mut() {
            match op(conn) {
                Ok(val) => return Ok(val),
                Err(first_err) => {
                    *guard = None;
                    if let Ok(mut fresh) = self.open_conn() {
                        match op(&mut fresh) {
                            Ok(val) => {
                                *guard = Some(fresh);
                                return Ok(val);
                            }
                            Err(retry_err) => {
                                return Err(format!("redis command failed after retry: {retry_err}"));
                            }
                        }
                    }
                    return Err(format!("redis command failed: {first_err}"));
                }
            }
        }

        Err("redis connection unavailable".to_string())
    }

    pub fn ping(&self) -> Result<(), String> {
        self.with_conn(|conn| redis::cmd("PING").query::<String>(conn))
            .map(|_| ())
    }

    fn rl_key(&self, tenant_id: &str) -> String {
        format!("{}:rl:{tenant_id}", self.key_prefix)
    }

    fn budget_key(&self, day: u64, tenant_id: &str) -> String {
        format!("{}:budget:{day}:{tenant_id}", self.key_prefix)
    }

    fn budget_index_key(&self, day: u64) -> String {
        format!("{}:budget_tenants:{day}", self.key_prefix)
    }

    fn session_key(&self, key: &str) -> String {
        format!("{}:sess:{key}", self.key_prefix)
    }

    fn session_index_key(&self) -> String {
        format!("{}:sessions_idx", self.key_prefix)
    }
}

impl RateLimitStore for RedisStateStore {
    fn check_and_record(&self, tenant_id: &str, limit_rpm: u32) -> RateLimitDecision {
        let key = self.rl_key(tenant_id);
        let now_ms = now_unix_ms();
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let member = format!("{now_ms}-{seq}");

        let res = self.with_conn(|conn| {
            Script::new(RATE_LIMIT_LUA)
                .key(&key)
                .arg(now_ms)
                .arg(limit_rpm)
                .arg(&member)
                .invoke::<(i64, i64, i64)>(conn)
        });

        match res {
            Ok((allowed, remaining, retry_after)) => RateLimitDecision {
                allowed: allowed != 0,
                limit: limit_rpm,
                remaining: u32::try_from(remaining.max(0)).unwrap_or(0),
                retry_after_secs: u64::try_from(retry_after.max(0)).unwrap_or(0),
            },
            Err(err) => {
                warn!(tenant = %tenant_id, fail_open = self.fail_open, error = %err, "redis rate limit check failed");
                if self.fail_open {
                    self.fallback_rate_limiter
                        .check_and_record(tenant_id, limit_rpm)
                } else {
                    RateLimitDecision {
                        allowed: false,
                        limit: limit_rpm,
                        remaining: 0,
                        retry_after_secs: 5,
                    }
                }
            }
        }
    }
}

impl BudgetStore for RedisStateStore {
    fn check_budget(
        &self,
        tenant_id: &str,
        limit_usd: Option<f64>,
        limit_tokens: Option<u64>,
    ) -> BudgetDecision {
        let day = current_utc_day();
        let key = self.budget_key(day, tenant_id);

        let res = self.with_conn(|conn| {
            redis::cmd("HMGET")
                .arg(&key)
                .arg("cost_microusd")
                .arg("tokens")
                .query::<(Option<i64>, Option<i64>)>(conn)
        });

        match res {
            Ok((micro_opt, tok_opt)) => {
                let spent_usd = micro_opt.unwrap_or(0).max(0) as f64 / 1_000_000.0;
                let used_tokens = u64::try_from(tok_opt.unwrap_or(0).max(0)).unwrap_or(0);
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
            Err(err) => {
                warn!(tenant = %tenant_id, fail_open = self.fail_open, error = %err, "redis budget check failed");
                if self.fail_open {
                    self.fallback_budget
                        .check_budget(tenant_id, limit_usd, limit_tokens)
                } else {
                    BudgetDecision {
                        allowed: false,
                        spent_usd: 0.0,
                        limit_usd,
                        used_tokens: 0,
                        limit_tokens,
                    }
                }
            }
        }
    }

    fn record_usage(&self, tenant_id: &str, cost_usd: f64, tokens: u64) {
        if cost_usd <= 0.0 && tokens == 0 {
            return;
        }
        let day = current_utc_day();
        let key = self.budget_key(day, tenant_id);
        let idx_key = self.budget_index_key(day);
        let delta_micro = to_cost_microusd(cost_usd.max(0.0));
        let delta_tokens = i64::try_from(tokens).unwrap_or(i64::MAX);

        let res = self.with_conn(|conn| {
            Script::new(BUDGET_RECORD_LUA)
                .key(&key)
                .key(&idx_key)
                .arg(delta_micro)
                .arg(delta_tokens)
                .arg(tenant_id)
                .invoke::<i64>(conn)
        });

        if let Err(err) = res {
            warn!(tenant = %tenant_id, error = %err, "redis budget record_usage failed");
            if self.fail_open {
                self.fallback_budget.record_usage(tenant_id, cost_usd, tokens);
            }
        }
    }

    fn snapshot(&self) -> Vec<TenantSpendSnapshot> {
        let day = current_utc_day();
        let idx_key = self.budget_index_key(day);
        let tenants = match self.with_conn(|conn| {
            redis::cmd("SMEMBERS")
                .arg(&idx_key)
                .query::<Vec<String>>(conn)
        }) {
            Ok(list) => list,
            Err(err) => {
                warn!(error = %err, "redis budget snapshot failed");
                return if self.fail_open {
                    self.fallback_budget.snapshot()
                } else {
                    Vec::new()
                };
            }
        };

        let mut out = Vec::new();
        for tid in tenants {
            let key = self.budget_key(day, &tid);
            if let Ok((micro_opt, tok_opt, req_opt)) = self.with_conn(|conn| {
                redis::cmd("HMGET")
                    .arg(&key)
                    .arg("cost_microusd")
                    .arg("tokens")
                    .arg("requests")
                    .query::<(Option<i64>, Option<i64>, Option<i64>)>(conn)
            }) {
                out.push(TenantSpendSnapshot {
                    tenant_id: tid,
                    day_bucket: day,
                    spent_usd: micro_opt.unwrap_or(0).max(0) as f64 / 1_000_000.0,
                    used_tokens: u64::try_from(tok_opt.unwrap_or(0).max(0)).unwrap_or(0),
                    requests: u64::try_from(req_opt.unwrap_or(0).max(0)).unwrap_or(0),
                });
            }
        }
        out.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
        out
    }
}

impl RedisStateStore {
    fn mutate_session_atomic<F>(
        &self,
        cfg: &SessionGuardConfig,
        session_key: &str,
        mut apply: F,
    ) -> Result<SessionEvaluation, String>
    where
        F: FnMut(&mut SessionStateData, u64) -> SessionEvaluation,
    {
        let rkey = self.session_key(session_key);
        let idx_key = self.session_index_key();
        let mut last_eval: Option<SessionEvaluation> = None;

        for attempt in 0..4 {
            let now_ms = now_unix_ms();
            let loaded = self.with_conn(|conn| {
                redis::cmd("GET").arg(&rkey).query::<Option<String>>(conn)
            })?;
            let expected_raw = loaded.as_deref().unwrap_or("");
            let mut state = match &loaded {
                Some(raw) => serde_json::from_str::<SessionStateData>(raw)
                    .unwrap_or_else(|_| SessionStateData::new(now_ms)),
                None => SessionStateData::new(now_ms),
            };

            let eval = apply(&mut state, now_ms);
            let serialized = serde_json::to_string(&state)
                .map_err(|e| format!("failed to serialize session state: {e}"))?;
            let expires_at_ms = now_ms.saturating_add(cfg.ttl_secs.saturating_mul(1000));

            let cas_ok = self.with_conn(|conn| {
                Script::new(SESSION_CAS_LUA)
                    .key(&rkey)
                    .key(&idx_key)
                    .arg(expected_raw)
                    .arg(&serialized)
                    .arg(cfg.ttl_secs)
                    .arg(expires_at_ms)
                    .arg(session_key)
                    .invoke::<i64>(conn)
            })?;

            if cas_ok == 1 {
                return Ok(eval);
            }
            last_eval = Some(eval);
            if attempt < 3 {
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        if let Some(eval) = last_eval {
            warn!(session = %session_key, "redis session CAS contention after retries");
            Ok(eval)
        } else {
            Err("redis session CAS failed".to_string())
        }
    }
}

impl SessionStore for RedisStateStore {
    fn evaluate_ingress(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        turn_risk: f32,
        tool_calls: &[String],
        has_tool_result: bool,
    ) -> SessionEvaluation {
        if !cfg.enabled || session_key.trim().is_empty() {
            return SessionEvaluation::allow(0.0, Vec::new());
        }
        match self.mutate_session_atomic(cfg, session_key, |state, now_ms| {
            state.evaluate_ingress(policy, cfg, turn_risk, tool_calls, has_tool_result, now_ms)
        }) {
            Ok(eval) => eval,
            Err(err) => {
                warn!(session = %session_key, fail_open = self.fail_open, error = %err, "redis session ingress failed");
                if self.fail_open {
                    return self.fallback_sessions.evaluate_ingress(
                        policy,
                        cfg,
                        session_key,
                        turn_risk,
                        tool_calls,
                        has_tool_result,
                    );
                }
                SessionEvaluation {
                    verdict: Verdict::Block,
                    cumulative_risk: 1.0,
                    taints: vec!["cluster_state_unavailable".to_string()],
                    findings: vec![ThreatFinding {
                        rule_id: "NG-CLUSTER-001".to_string(),
                        category: "distributed_state_unavailable".to_string(),
                        severity: Severity::Critical,
                        confidence: 1.0,
                        evidence: "Redis cluster session store unreachable (fail-closed)".to_string(),
                    }],
                }
            }
        }
    }

    fn evaluate_egress_tools(
        &self,
        policy: &PolicyConfig,
        cfg: &SessionGuardConfig,
        session_key: &str,
        response_tool_calls: &[String],
    ) -> SessionEvaluation {
        if !cfg.enabled || session_key.trim().is_empty() || response_tool_calls.is_empty() {
            return SessionEvaluation::allow(0.0, Vec::new());
        }
        match self.mutate_session_atomic(cfg, session_key, |state, now_ms| {
            state.evaluate_egress_tools(policy, cfg, response_tool_calls, now_ms)
        }) {
            Ok(eval) => eval,
            Err(err) => {
                warn!(session = %session_key, fail_open = self.fail_open, error = %err, "redis session egress failed");
                if self.fail_open {
                    return self.fallback_sessions.evaluate_egress_tools(
                        policy,
                        cfg,
                        session_key,
                        response_tool_calls,
                    );
                }
                SessionEvaluation {
                    verdict: Verdict::Block,
                    cumulative_risk: 1.0,
                    taints: vec!["cluster_state_unavailable".to_string()],
                    findings: vec![ThreatFinding {
                        rule_id: "NG-CLUSTER-001".to_string(),
                        category: "distributed_state_unavailable".to_string(),
                        severity: Severity::Critical,
                        confidence: 1.0,
                        evidence: "Redis cluster session store unreachable on egress (fail-closed)"
                            .to_string(),
                    }],
                }
            }
        }
    }

    fn snapshot(&self) -> Vec<SessionSnapshot> {
        let now_ms = now_unix_ms();
        let idx_key = self.session_index_key();
        let keys = match self.with_conn(|conn| {
            let _: i64 = redis::cmd("ZREMRANGEBYSCORE")
                .arg(&idx_key)
                .arg("-inf")
                .arg(now_ms)
                .query(conn)?;
            redis::cmd("ZRANGE")
                .arg(&idx_key)
                .arg(0_isize)
                .arg(-1_isize)
                .query::<Vec<String>>(conn)
        }) {
            Ok(list) => list,
            Err(err) => {
                warn!(error = %err, "redis session snapshot failed");
                return if self.fail_open {
                    self.fallback_sessions.snapshot()
                } else {
                    Vec::new()
                };
            }
        };

        if keys.is_empty() {
            return Vec::new();
        }

        let rkeys: Vec<String> = keys.iter().map(|k| self.session_key(k)).collect();
        let values = match self.with_conn(|conn| {
            let mut cmd = redis::cmd("MGET");
            for rk in &rkeys {
                cmd.arg(rk);
            }
            cmd.query::<Vec<Option<String>>>(conn)
        }) {
            Ok(vals) => vals,
            Err(err) => {
                warn!(error = %err, "redis session MGET snapshot failed");
                return if self.fail_open {
                    self.fallback_sessions.snapshot()
                } else {
                    Vec::new()
                };
            }
        };

        let mut out = Vec::new();
        for (skey, val_opt) in keys.into_iter().zip(values) {
            if let Some(raw) = val_opt
                && let Ok(state) = serde_json::from_str::<SessionStateData>(&raw)
            {
                out.push(state.to_snapshot(skey));
            }
        }
        out.sort_by(|a, b| a.session_key.cmp(&b.session_key));
        out
    }

    fn active_session_count(&self) -> usize {
        let now_ms = now_unix_ms();
        let idx_key = self.session_index_key();
        match self.with_conn(|conn| {
            let _: i64 = redis::cmd("ZREMRANGEBYSCORE")
                .arg(&idx_key)
                .arg("-inf")
                .arg(now_ms)
                .query(conn)?;
            redis::cmd("ZCARD").arg(&idx_key).query::<usize>(conn)
        }) {
            Ok(cnt) => cnt,
            Err(_) => {
                if self.fail_open {
                    self.fallback_sessions.active_session_count()
                } else {
                    0
                }
            }
        }
    }

    fn health_check(&self) -> Result<(), String> {
        self.ping()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;

    #[derive(Default)]
    struct MockRedisDb {
        kv: HashMap<String, String>,
        hashes: HashMap<String, HashMap<String, i64>>,
        sets: HashMap<String, HashSet<String>>,
        zsets: HashMap<String, HashSet<String>>,
        rl_counts: HashMap<String, i64>,
        scripts: HashMap<String, String>,
    }

    fn read_resp_command(reader: &mut BufReader<&std::net::TcpStream>) -> Option<Vec<String>> {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 {
            return None;
        }
        let count: usize = header.trim().strip_prefix('*')?.parse().ok()?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let mut len_line = String::new();
            reader.read_line(&mut len_line).ok()?;
            let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).ok()?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).ok()?;
            args.push(String::from_utf8_lossy(&buf).to_string());
        }
        Some(args)
    }

    fn spawn_mock_redis() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock redis");
        let addr = listener.local_addr().expect("mock redis addr");
        let db = Arc::new(Mutex::new(MockRedisDb::default()));

        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let db_clone = Arc::clone(&db);
                std::thread::spawn(move || {
                    let mut writer = stream.try_clone().expect("clone stream");
                    let mut reader = BufReader::new(&stream);
                    let mut pending_sha: Option<String> = None;
                    while let Some(cmd) = read_resp_command(&mut reader) {
                        if cmd.is_empty() {
                            break;
                        }
                        let op = cmd[0].to_ascii_uppercase();
                        let reply = match op.as_str() {
                            "PING" => "+PONG\r\n".to_string(),
                            "GET" => {
                                let guard = db_clone.lock().unwrap();
                                match guard.kv.get(&cmd[1]) {
                                    Some(v) => format!("${}\r\n{v}\r\n", v.len()),
                                    None => "$-1\r\n".to_string(),
                                }
                            }
                            "MGET" => {
                                let guard = db_clone.lock().unwrap();
                                let mut out = format!("*{}\r\n", cmd.len() - 1);
                                for k in &cmd[1..] {
                                    match guard.kv.get(k) {
                                        Some(v) => out.push_str(&format!("${}\r\n{v}\r\n", v.len())),
                                        None => out.push_str("$-1\r\n"),
                                    }
                                }
                                out
                            }
                            "SET" => {
                                let mut guard = db_clone.lock().unwrap();
                                guard.kv.insert(cmd[1].clone(), cmd[2].clone());
                                "+OK\r\n".to_string()
                            }
                            "ZADD" => {
                                let mut guard = db_clone.lock().unwrap();
                                guard
                                    .zsets
                                    .entry(cmd[1].clone())
                                    .or_default()
                                    .insert(cmd[3].clone());
                                ":1\r\n".to_string()
                            }
                            "ZREMRANGEBYSCORE" => ":0\r\n".to_string(),
                            "ZCARD" => {
                                let guard = db_clone.lock().unwrap();
                                let n = guard.zsets.get(&cmd[1]).map_or(0, HashSet::len);
                                format!(":{n}\r\n")
                            }
                            "ZRANGE" => {
                                let guard = db_clone.lock().unwrap();
                                let mut items: Vec<String> = guard
                                    .zsets
                                    .get(&cmd[1])
                                    .map(|s| s.iter().cloned().collect())
                                    .unwrap_or_default();
                                items.sort();
                                let mut out = format!("*{}\r\n", items.len());
                                for it in items {
                                    out.push_str(&format!("${}\r\n{it}\r\n", it.len()));
                                }
                                out
                            }
                            "HMGET" => {
                                let guard = db_clone.lock().unwrap();
                                let mut out = format!("*{}\r\n", cmd.len() - 2);
                                for field in &cmd[2..] {
                                    if let Some(val) =
                                        guard.hashes.get(&cmd[1]).and_then(|h| h.get(field))
                                    {
                                        let s = val.to_string();
                                        out.push_str(&format!("${}\r\n{s}\r\n", s.len()));
                                    } else {
                                        out.push_str("$-1\r\n");
                                    }
                                }
                                out
                            }
                            "SMEMBERS" => {
                                let guard = db_clone.lock().unwrap();
                                let items: Vec<String> = guard
                                    .sets
                                    .get(&cmd[1])
                                    .map(|s| s.iter().cloned().collect())
                                    .unwrap_or_default();
                                let mut out = format!("*{}\r\n", items.len());
                                for it in items {
                                    out.push_str(&format!("${}\r\n{it}\r\n", it.len()));
                                }
                                out
                            }
                            "SCRIPT" => {
                                if cmd.len() >= 3 && cmd[1].eq_ignore_ascii_case("LOAD") {
                                    let sha = pending_sha
                                        .take()
                                        .unwrap_or_else(|| format!("sha_{}", cmd[2].len()));
                                    let mut guard = db_clone.lock().unwrap();
                                    guard.scripts.insert(sha.clone(), cmd[2].clone());
                                    format!("${}\r\n{sha}\r\n", sha.len())
                                } else {
                                    "+OK\r\n".to_string()
                                }
                            }
                            "EVALSHA" | "EVAL" => {
                                let mut guard = db_clone.lock().unwrap();
                                let script_opt = if op == "EVALSHA" {
                                    match guard.scripts.get(&cmd[1]).cloned() {
                                        Some(s) => Some(s),
                                        None => {
                                            pending_sha = Some(cmd[1].clone());
                                            None
                                        }
                                    }
                                } else {
                                    Some(cmd[1].clone())
                                };
                                match script_opt {
                                    None => "-NOSCRIPT No matching script\r\n".to_string(),
                                    Some(script) if script.contains("ZREMRANGEBYSCORE") => {
                                        let key = &cmd[3];
                                        let limit: i64 = cmd[5].parse().unwrap_or(1);
                                        let entry = guard.rl_counts.entry(key.clone()).or_insert(0);
                                        if *entry >= limit {
                                            "*3\r\n:0\r\n:0\r\n:12\r\n".to_string()
                                        } else {
                                            *entry += 1;
                                            let rem = limit - *entry;
                                            format!("*3\r\n:1\r\n:{rem}\r\n:0\r\n")
                                        }
                                    }
                                    Some(script) if script.contains("HINCRBY") => {
                                        let key = cmd[3].clone();
                                        let idx_key = cmd[4].clone();
                                        let delta_micro: i64 = cmd[5].parse().unwrap_or(0);
                                        let delta_tokens: i64 = cmd[6].parse().unwrap_or(0);
                                        let tid = cmd[7].clone();
                                        let h = guard.hashes.entry(key).or_default();
                                        *h.entry("cost_microusd".to_string()).or_insert(0) +=
                                            delta_micro;
                                        *h.entry("tokens".to_string()).or_insert(0) += delta_tokens;
                                        *h.entry("requests".to_string()).or_insert(0) += 1;
                                        guard.sets.entry(idx_key).or_default().insert(tid);
                                        ":1\r\n".to_string()
                                    }
                                    Some(_) => {
                                        let key = cmd[3].clone();
                                        let idx_key = cmd[4].clone();
                                        let expected = &cmd[5];
                                        let next_val = cmd[6].clone();
                                        let skey = cmd[9].clone();
                                        let cur = guard.kv.get(&key).map(String::as_str).unwrap_or("");
                                        if cur == expected.as_str() {
                                            guard.kv.insert(key, next_val);
                                            guard.zsets.entry(idx_key).or_default().insert(skey);
                                            ":1\r\n".to_string()
                                        } else {
                                            ":0\r\n".to_string()
                                        }
                                    }
                                }
                            }
                            _ => "+OK\r\n".to_string(),
                        };
                        if writer.write_all(reply.as_bytes()).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn enforces_cross_node_rate_limit_budget_and_taint_via_shared_redis() {
        let addr = spawn_mock_redis();
        let url = format!("redis://{addr}/0");

        let node_a = RedisStateStore::connect(&url, "ng-test".to_string(), false).expect("node a");
        let node_b = RedisStateStore::connect(&url, "ng-test".to_string(), false).expect("node b");
        node_a.ping().expect("ping a");
        node_b.ping().expect("ping b");

        let d1 = node_a.check_and_record("acme", 2);
        assert!(d1.allowed);
        assert_eq!(d1.remaining, 1);

        let d2 = node_b.check_and_record("acme", 2);
        assert!(d2.allowed);
        assert_eq!(d2.remaining, 0);

        let d3 = node_a.check_and_record("acme", 2);
        assert!(!d3.allowed);
        assert_eq!(d3.retry_after_secs, 12);

        node_a.record_usage("acme", 1.25, 500);
        let b_check = node_b.check_budget("acme", Some(1.00), None);
        assert!(!b_check.allowed);
        assert!((b_check.spent_usd - 1.25).abs() < 1e-6);
        assert_eq!(b_check.used_tokens, 500);
        let budget_snap = BudgetStore::snapshot(&node_b);
        assert_eq!(budget_snap.len(), 1);
        assert_eq!(budget_snap[0].requests, 1);

        let policy = PolicyConfig::default_strict();
        let cfg = SessionGuardConfig::default();

        let t1 = node_a.evaluate_ingress(
            &policy,
            &cfg,
            "acme:sess-cross-node",
            0.0,
            &["read_customer_db".to_string()],
            false,
        );
        assert_eq!(t1.verdict, Verdict::Allow);
        assert!(t1.taints.contains(&"sensitive_read".to_string()));

        let t2 = node_b.evaluate_egress_tools(
            &policy,
            &cfg,
            "acme:sess-cross-node",
            &["http_post".to_string()],
        );
        assert_eq!(t2.verdict, Verdict::Block);
        assert_eq!(t2.findings[0].rule_id, "NG-AGENT-001");
        assert_eq!(node_b.active_session_count(), 1);
        let sess_snap = SessionStore::snapshot(&node_b);
        assert_eq!(sess_snap.len(), 1);
        assert_eq!(sess_snap[0].session_key, "acme:sess-cross-node");
    }

    #[test]
    fn enforces_fail_closed_and_fail_open_policies_when_redis_is_down() {
        let closed =
            RedisStateStore::connect("redis://127.0.0.1:1/0", "ng-down".to_string(), false)
                .expect("closed store");
        let policy = PolicyConfig::default_strict();
        let cfg = SessionGuardConfig::default();

        assert!(!closed.check_and_record("t1", 10).allowed);
        assert!(!closed.check_budget("t1", Some(10.0), None).allowed);
        let blocked_sess = closed.evaluate_ingress(&policy, &cfg, "s1", 0.0, &[], false);
        assert_eq!(blocked_sess.verdict, Verdict::Block);
        assert_eq!(blocked_sess.findings[0].rule_id, "NG-CLUSTER-001");

        let open = RedisStateStore::connect("redis://127.0.0.1:1/0", "ng-open".to_string(), true)
            .expect("open store");
        assert!(open.check_and_record("t1", 10).allowed);
        assert!(open.check_budget("t1", Some(10.0), None).allowed);
        let allowed_sess = open.evaluate_ingress(
            &policy,
            &cfg,
            "s-local",
            0.0,
            &["read_customer_db".to_string()],
            false,
        );
        assert_eq!(allowed_sess.verdict, Verdict::Allow);
        let blocked_local_sink =
            open.evaluate_egress_tools(&policy, &cfg, "s-local", &["http_post".to_string()]);
        assert_eq!(blocked_local_sink.verdict, Verdict::Block);
        assert_eq!(blocked_local_sink.findings[0].rule_id, "NG-AGENT-001");
    }
}
