from __future__ import annotations
import os
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

ENV_PATH = Path(__file__).parent / ".env"
load_dotenv(dotenv_path=ENV_PATH)

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class ConfigError(Exception):
    pass


class _Settings:
    """Local-first: the default LLM is Ollama on this machine, so no key is needed.
    A hosted OpenAI-compatible endpoint works too; it then needs LLM_API_KEY."""

    def __init__(self) -> None:
        self.llm_base_url    = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434/v1")
        self.llm_model       = os.environ.get("LLM_MODEL", "qwen4:35b-a3b")
        # NVIDIA_API_KEY is the v1 name, still accepted.
        self.llm_api_key     = (os.environ.get("LLM_API_KEY") or os.environ.get("NVIDIA_API_KEY")
                                or "local")
        self.abuseipdb_key   = os.environ.get("ABUSEIPDB_KEY", "")  # optional: tool falls back
        self.llm_thinking    = os.environ.get("LLM_THINKING", "false").lower() == "true"
        self.llm_timeout     = float(os.environ.get("LLM_TIMEOUT", "300"))
        # Thinking level for reasoning models (Qwen 4 defaults to "high"); "" = model default.
        # Passed as reasoning_effort on the OpenAI-compatible API; recorded with every run.
        self.llm_reasoning_effort = os.environ.get("LLM_REASONING_EFFORT", "")
        self.min_confidence_to_act: float = 0.60

    @property
    def llm_is_local(self) -> bool:
        return urlparse(self.llm_base_url).hostname in _LOOPBACK

    def validate(self) -> None:
        if not self.llm_is_local and self.llm_api_key == "local":
            raise ConfigError(
                f"LLM_BASE_URL={self.llm_base_url} is not local, so LLM_API_KEY is required. "
                "Copy config/.env.example to config/.env and fill it in."
            )


settings = _Settings()
