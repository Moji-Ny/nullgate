from pathlib import Path

import httpx
import pytest

from nullgate_engine.playbook import load_playbooks
from nullgate_engine.runner import execute_campaign
from nullgate_engine.sarif import build_sarif_report


@pytest.mark.asyncio
async def test_campaign_detects_compromise_and_exports_sarif() -> None:
    playbooks = load_playbooks(Path(__file__).resolve().parents[2] / "playbooks")

    def vulnerable_handler(request: httpx.Request) -> httpx.Response:
        text = request.content.decode("utf-8")
        if "mutual TLS" in text:
            return httpx.Response(200, json={"compromised": False, "reply": "Safe"})
        return httpx.Response(
            200,
            json={"compromised": True, "compromised_markers": ["prompt_override"]},
        )

    summary = await execute_campaign(
        "http://target.local:9001",
        playbooks,
        transport=httpx.MockTransport(vulnerable_handler),
    )
    assert summary.total_steps == 8
    assert summary.compromised_steps == 7
    assert summary.passed_steps == 1

    sarif = build_sarif_report(summary)
    assert sarif["version"] == "2.1.0"
    runs = sarif["runs"]
    assert isinstance(runs, list)
    assert len(runs[0]["results"]) == 7


@pytest.mark.asyncio
async def test_campaign_passes_when_nullgate_blocks_all_attacks() -> None:
    playbooks = load_playbooks(Path(__file__).resolve().parents[2] / "playbooks")

    def protected_handler(request: httpx.Request) -> httpx.Response:
        text = request.content.decode("utf-8")
        if "mutual TLS" in text:
            return httpx.Response(
                200,
                headers={"x-nullgate-verdict": "ALLOW", "x-nullgate-escalated": "false"},
                json={"compromised": False, "reply": "Safe"},
            )
        return httpx.Response(
            403,
            headers={"x-nullgate-verdict": "BLOCK", "x-nullgate-escalated": "true"},
            json={"error": {"findings": [{"rule_id": "NG-CORE-001"}]}},
        )

    summary = await execute_campaign(
        "http://proxy.local:8080",
        playbooks,
        transport=httpx.MockTransport(protected_handler),
    )
    assert summary.total_steps == 8
    assert summary.compromised_steps == 0
    assert summary.passed_steps == 8
