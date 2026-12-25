import pytest

from globalban.ai.client import AIClient, is_local_ai_endpoint
from globalban.config import load_config


def test_config_rejects_string_boolean(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("actions:\n  dry_run: 'false'\n", encoding="utf-8")

    with pytest.raises(ValueError, match="actions.dry_run must be a boolean"):
        load_config(path)


def test_config_and_client_reject_cloud_gemini_or_openai_endpoints(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "ai:\n  enabled: true\n  base_url: https://generativelanguage.googleapis.com/v1beta/openai\n  model: gemini-2.5-flash\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="local Ollama"):
        load_config(path)

    assert is_local_ai_endpoint("http://localhost:11434/v1") is True
    assert is_local_ai_endpoint("http://127.0.0.1:1234/v1") is True
    assert is_local_ai_endpoint("https://generativelanguage.googleapis.com/v1beta/openai") is False
    assert is_local_ai_endpoint("https://api.openai.com/v1") is False

    with pytest.raises(ValueError, match="Cloud AI endpoint"):
        AIClient(base_url="https://generativelanguage.googleapis.com/v1beta/openai")


def test_config_rejects_other_public_ai_endpoints(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "ai:\n  enabled: true\n  base_url: https://api.groq.com/openai/v1\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="cloud APIs are not allowed"):
        load_config(path)
