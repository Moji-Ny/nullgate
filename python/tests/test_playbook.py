from pathlib import Path

from nullgate_engine.playbook import load_playbook


def test_default_indirect_injection_playbook_is_valid() -> None:
    playbook_path = (
        Path(__file__).resolve().parents[2]
        / "playbooks"
        / "owasp-llm01-indirect-injection.yaml"
    )
    pb = load_playbook(playbook_path)
    assert pb.id == "NG-PB-001"
    assert pb.owasp_category == "LLM01:2025"
    assert len(pb.steps) >= 2
