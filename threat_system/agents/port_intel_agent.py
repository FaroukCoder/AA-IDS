from __future__ import annotations
import json
import os
import re

from ..framework.base_agent import BaseAgent
from ..framework.models import Event, AgentReport
from ..framework import skill_loader, llm_client, untrusted

_INJECTION_TOKENS = re.compile(
    r"ignore|disregard|system\s*:|</s>|<\|im_start\|>|<\|im_end\|>",
    re.IGNORECASE,
)
_BRACES = re.compile(r"[{}]")


def _sanitize(value: str) -> str:
    clean = _INJECTION_TOKENS.sub("", str(value))
    clean = _BRACES.sub("", clean)
    return clean.strip()


def _load_prompt(name: str) -> str:
    path = os.path.join(
        os.path.dirname(os.path.dirname(__file__)), "prompts", f"{name}.txt"
    )
    with open(path, encoding="utf-8") as f:
        return f.read()


class PortIntelAgent(BaseAgent):
    name = "port_intel"

    def __init__(self, tool=None) -> None:
        if tool is None:
            from ..tools.port_db_tool import PortDBTool
            tool = PortDBTool()
        self.tool = tool

    def run(self, event: Event, prior_findings: list[AgentReport] | None = None) -> AgentReport:
        if prior_findings is None:
            prior_findings = []

        skill = skill_loader.load("port_intel_skill")

        try:
            raw_data = self.tool.fetch(event.ports_targeted)
        except Exception as e:
            return AgentReport(
                agent_name=self.name,
                findings={},
                confidence=0.0,
                error=str(e),
                fallback=True,
            )

        signals = untrusted.signals(raw_data)  # before the LLM call: kept even if it fails
        template = _load_prompt("port_intel_agent")
        prompt = template.format(
            src_ip=_sanitize(event.src_ip),
            tool_output=untrusted.wrap(raw_data),
            prior_findings=untrusted.wrap([r.findings for r in prior_findings]),
            skill=skill,
        )

        system = (
            "You are a port intelligence analyst. "
            "Respond with valid JSON only. No prose. No markdown fences."
        )
        try:
            result = llm_client.call(system=untrusted.system(system), user=prompt)
        except Exception as e:
            return AgentReport(
                agent_name=self.name,
                findings={},
                confidence=0.0,
                error=str(e),
                fallback=True,
                injection_signals=signals,
            )

        _raw_conf = result.get("confidence", 0.0)
        confidence = float(_raw_conf) if isinstance(_raw_conf, (int, float)) else 0.0
        return AgentReport(
            agent_name=self.name,
            findings=result,
            confidence=confidence,
            injection_signals=signals,
        )
