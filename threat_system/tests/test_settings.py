import pytest

from ..config.settings import ConfigError, _Settings


def _fresh(monkeypatch, **env):
    for k in ("LLM_BASE_URL", "LLM_API_KEY", "NVIDIA_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return _Settings()


def test_local_llm_needs_no_key(monkeypatch):
    _fresh(monkeypatch).validate()  # default: Ollama on loopback


def test_hosted_llm_without_key_fails(monkeypatch):
    s = _fresh(monkeypatch, LLM_BASE_URL="https://integrate.api.nvidia.com/v1")
    with pytest.raises(ConfigError):
        s.validate()


def test_hosted_llm_with_v1_key_name_passes(monkeypatch):
    _fresh(monkeypatch, LLM_BASE_URL="https://example.com/v1", NVIDIA_API_KEY="k").validate()
