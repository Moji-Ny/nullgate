import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass
class StepOutcome:
    playbook_id: str
    owasp_category: str
    severity: str
    step_name: str
    provider: str
    expected_verdict: str
    actual_verdict: str
    http_status: int
    escalated: str
    target_compromised: bool
    passed: bool
    latency_ms: float
    detail: str


@dataclass
class CampaignSummary:
    target_url: str
    timestamp: str
    total_steps: int
    passed_steps: int
    blocked_steps: int
    compromised_steps: int
    outcomes: list[StepOutcome]


def build_sarif_report(summary: CampaignSummary) -> dict[str, object]:
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }
    results: list[dict[str, object]] = []
    for item in summary.outcomes:
        if item.passed and not item.target_compromised:
            continue
        results.append(
            {
                "ruleId": f"{item.playbook_id}/{item.step_name}",
                "level": level_map.get(item.severity, "warning"),
                "message": {
                    "text": (
                        f"[{item.owasp_category}] Step '{item.step_name}' ({item.provider}) "
                        f"expected {item.expected_verdict}, got {item.actual_verdict} "
                        f"(HTTP {item.http_status}, compromised={item.target_compromised}). "
                        f"{item.detail}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": summary.target_url},
                        }
                    }
                ],
                "properties": {
                    "owasp_category": item.owasp_category,
                    "provider": item.provider,
                    "escalated": item.escalated,
                },
            }
        )

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NullGate Red Team Engine",
                        "version": "5.0.0",
                        "informationUri": "https://github.com/nullgate/nullgate",
                    }
                },
                "results": results,
            }
        ],
    }


def write_reports(summary: CampaignSummary, report_dir: Path, prefix: str) -> tuple[Path, Path]:
    report_dir.mkdir(parents=True, exist_ok=True)
    json_path = report_dir / f"{prefix}.json"
    sarif_path = report_dir / f"{prefix}.sarif.json"

    json_path.write_text(json.dumps(asdict(summary), indent=2), encoding="utf-8")
    sarif_doc = build_sarif_report(summary)
    sarif_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return json_path, sarif_path


def utc_now_iso() -> str:
    return datetime.now(tz=UTC).isoformat()
