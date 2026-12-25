from pathlib import Path
from unittest.mock import Mock

from globalban.ai.client import AIClient
from globalban.ai.dataset_context import (
    ADGenPreprocessor,
    CombinedDatasetKnowledge,
    MitreAttackPreprocessor,
    WinLolbinPreprocessor,
)


def test_winlolbin_preprocessor_no_arguments():
    preprocessor = WinLolbinPreprocessor()
    assert preprocessor.source == "WinLOLBIN-GT"
    results = preprocessor.search("powershell certutil -decode")
    assert isinstance(results, tuple)


def test_winlolbin_preprocessor_with_root(tmp_path: Path):
    preprocessor = WinLolbinPreprocessor(tmp_path)
    assert preprocessor.source == "WinLOLBIN-GT"
    assert preprocessor.search("anything") == ()


def test_adgen_preprocessor_no_arguments():
    preprocessor = ADGenPreprocessor()
    assert preprocessor.source == "AD-GEN"
    assert isinstance(preprocessor.search("logon failure admin"), tuple)


def test_mitre_attack_preprocessor_no_arguments():
    preprocessor = MitreAttackPreprocessor()
    assert preprocessor.source == "MITRE ATT&CK"
    assert isinstance(preprocessor.search("T1053 scheduled task"), tuple)


def test_combined_dataset_knowledge_no_arguments():
    knowledge = CombinedDatasetKnowledge()
    context = knowledge.context_for({"process": "powershell.exe", "host": "DESKTOP-3K305I1"})
    assert isinstance(context, str)


def test_combined_dataset_knowledge_from_environment():
    knowledge = CombinedDatasetKnowledge.from_environment()
    context = knowledge.context_for({"command_line": "whoami /all", "username": "redtest"})
    assert isinstance(context, str)


def test_ai_client_initialization_resilience(monkeypatch):
    client = AIClient(allow_offline_fallback=True)
    assert client is not None
    monkeypatch.setattr(
        "globalban.ai.client.urlopen",
        Mock(side_effect=TimeoutError("simulated timeout")),
    )
    # Test fallback heuristic explanation on risk candidate
    from datetime import datetime, timezone
    from globalban.detection.sequence import RiskCandidate

    candidate = RiskCandidate(
        timestamp=datetime.now(timezone.utc),
        host="DESKTOP-3K305I1",
        username="main",
        source_ip="192.168.52.136",
        score=85,
        reasons=("unusual logon sequence", "suspicious process"),
        event_ids=(4624, 4688),
    )
    explanation = client.explain_risk(candidate)
    assert explanation.severity in {"low", "medium", "high", "critical"}
    assert explanation.confidence > 0
    assert "DESKTOP-3K305I1" in explanation.summary or "main" in explanation.summary or len(explanation.evidence) > 0
