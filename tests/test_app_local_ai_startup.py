import os
from queue import Queue

import pytest

from globalban.config import AIConfig
from globalban.app import GlobalBanApp, _apply_chat_ai_settings, local_ai_start_command


def test_local_ai_start_command_only_starts_local_ollama(monkeypatch):
    monkeypatch.setattr("globalban.app.shutil.which", lambda name: "C:\\ollama\\ollama.exe")

    assert local_ai_start_command("ollama", "http://127.0.0.1:11434/v1") == (
        "C:\\ollama\\ollama.exe",
        "serve",
    )
    assert local_ai_start_command("lmstudio", "http://127.0.0.1:1234/v1") is None
    assert local_ai_start_command("ollama", "http://192.168.52.136:11434/v1") is None


def test_local_ai_start_command_does_not_fake_missing_ollama(monkeypatch):
    monkeypatch.setattr("globalban.app.shutil.which", lambda _name: None)

    assert local_ai_start_command("ollama", "http://localhost:11434/v1") is None


def test_chat_uses_selected_local_model_and_endpoint(monkeypatch):
    monkeypatch.setenv("GLOBALBAN_AI_MODEL", "previous")
    monkeypatch.setenv("GLOBALBAN_AI_MODEL_SMALL", "previous")
    monkeypatch.setenv("GLOBALBAN_AI_BASE_URL", "http://previous.local/v1")

    _apply_chat_ai_settings("  qwen2.5:3b  ", " http://localhost:1234/v1 ")

    assert os.environ["GLOBALBAN_AI_MODEL"] == "qwen2.5:3b"
    assert os.environ["GLOBALBAN_AI_MODEL_SMALL"] == "qwen2.5:3b"
    assert os.environ["GLOBALBAN_AI_BASE_URL"] == "http://localhost:1234/v1"


def test_chat_rejects_non_local_ai_endpoint():
    with pytest.raises(ValueError, match="only supports local"):
        _apply_chat_ai_settings("qwen2.5:3b", "https://api.example.com/v1")


def test_missing_local_ai_emits_warning_and_does_not_prevent_monitor(monkeypatch):
    class Status:
        value = ""

        def set(self, value):
            self.value = value

    def unavailable(*_args, **_kwargs):
        raise OSError("offline")

    app = GlobalBanApp.__new__(GlobalBanApp)
    app._output_queue = Queue()
    app._ai_status = Status()
    app._ai_process = None
    monkeypatch.setattr("globalban.app.urlopen", unavailable)
    monkeypatch.setattr("globalban.app.local_ai_start_command", lambda *args: None)

    app._prepare_local_ai(AIConfig(enabled=True, provider="ollama", base_url="http://127.0.0.1:11434/v1"))

    assert "Monitor will continue without AI." in app._output_queue.get_nowait()
    assert app._ai_status.value == "AI: unavailable"


def test_local_ai_readiness_reports_when_models_endpoint_responds(monkeypatch):
    class Process:
        def poll(self):
            return None

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    app = GlobalBanApp.__new__(GlobalBanApp)
    app._output_queue = Queue()
    monkeypatch.setattr("globalban.app.urlopen", lambda *_args, **_kwargs: Response())

    app._wait_for_local_ai("http://127.0.0.1:11434/v1", Process())

    assert app._output_queue.get_nowait() == "[AI] runtime connected"
