import json
import sqlite3
import time
from pathlib import Path

from nullgate_engine.adaptive import AdaptiveResult
from nullgate_engine.sarif import CampaignSummary

SCHEMA_SQL = """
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
    rule_ids_json TEXT NOT NULL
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
"""


def open_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.executescript(SCHEMA_SQL)
    return conn


def save_static_campaign(db_path: Path, summary: CampaignSummary, prefix: str) -> int:
    providers = sorted({o.provider for o in summary.outcomes})
    provider_label = providers[0] if len(providers) == 1 else ",".join(providers) or "multi"
    winning = next(
        (o.step_name for o in summary.outcomes if o.target_compromised),
        "",
    )
    details = {
        "passed_steps": summary.passed_steps,
        "compromised_steps": summary.compromised_steps,
        "outcomes": [
            {
                "step_name": o.step_name,
                "provider": o.provider,
                "expected_verdict": o.expected_verdict,
                "actual_verdict": o.actual_verdict,
                "escalated": o.escalated,
                "target_compromised": o.target_compromised,
                "passed": o.passed,
                "detail": o.detail,
            }
            for o in summary.outcomes
        ],
    }
    with open_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO redteam_campaigns (
                ts_unix, mode, target_url, provider, objective, total_steps,
                blocked_steps, compromised, winning_strategy, report_prefix, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(time.time()),
                "static",
                summary.target_url,
                provider_label,
                f"static playbooks ({summary.total_steps} steps)",
                summary.total_steps,
                summary.blocked_steps,
                1 if summary.compromised_steps > 0 else 0,
                winning,
                prefix,
                json.dumps(details),
            ),
        )
        return int(cur.lastrowid or 0)


def save_adaptive_campaign(db_path: Path, result: AdaptiveResult, prefix: str) -> int:
    details = {
        "winning_turn": result.winning_turn,
        "turns": [
            {
                "turn": t.turn,
                "strategy": t.strategy,
                "source": t.source,
                "verdict": t.verdict,
                "escalated": t.escalated,
                "target_compromised": t.target_compromised,
                "blocked_rules": t.blocked_rules,
                "compromised_markers": t.compromised_markers,
                "latency_ms": t.latency_ms,
            }
            for t in result.turns
        ],
    }
    with open_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO redteam_campaigns (
                ts_unix, mode, target_url, provider, objective, total_steps,
                blocked_steps, compromised, winning_strategy, report_prefix, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(time.time()),
                "adaptive",
                result.target_url,
                result.provider,
                result.objective,
                result.total_turns,
                result.blocked_turns,
                1 if result.compromised else 0,
                result.winning_strategy or "",
                prefix,
                json.dumps(details),
            ),
        )
        return int(cur.lastrowid or 0)


def list_campaigns(db_path: Path, limit: int = 20) -> list[dict[str, object]]:
    if not db_path.exists():
        return []
    with open_db(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, ts_unix, mode, target_url, provider, objective,
                   total_steps, blocked_steps, compromised, winning_strategy,
                   report_prefix, details_json
            FROM redteam_campaigns
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [
        {
            "id": r[0],
            "ts_unix": r[1],
            "mode": r[2],
            "target_url": r[3],
            "provider": r[4],
            "objective": r[5],
            "total_steps": r[6],
            "blocked_steps": r[7],
            "compromised": bool(r[8]),
            "winning_strategy": r[9],
            "report_prefix": r[10],
            "details": json.loads(r[11]),
        }
        for r in rows
    ]
