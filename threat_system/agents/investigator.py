"""v2 investigator: one LLM that calls deterministic tools in a loop.

v1 spent 6 LLM calls per alert (a dispatch call, one LLM per specialist that only
re-summarised one lookup, and a synthesis call). Here the specialists are plain
tools; the LLM chooses which to call and when to stop, so an alert costs the
turns it actually needs. Each tool still reports under its dashboard character.

Security properties:
- Tools take no arguments: the LLM cannot choose what to look up (no SSRF, no
  lookups of other hosts); every tool reads the one alert being investigated.
- Tool output is typed (framework/quarantine.py): no attacker-written text.
- Private addresses are never sent to WHOIS/DNS/reputation services.
- The verdict cites the facts it used; each citation is checked against what
  the tool really returned (evidence_supported / evidence_cited).
"""
from __future__ import annotations

import ipaddress
import json
import time
from typing import Any, Callable

from ..config.settings import settings
from ..framework import llm_client, quarantine, untrusted
from ..framework.models import AgentReport, Event, InvestigatorResult

VALID_ACTIONS = ("block_ip", "alert_admin", "log_only", "escalate_human")
VALID_CLASSES = ("benign", "suspicious", "malicious")
# APR-008: the prompt is a versioned artifact; rows record the version and model used.
# VALIDATED_AGAINST lists models whose dev-set eval (evaluation/triage_eval.py --split dev)
# passed for this version; a model or prompt change re-runs it (APR-021).
PROMPT_VERSION = "2.2.0"
# Dev-set history (ADR-0009 gate, Qwen 2.5 7B, Wednesday, 10 attacks / 30 false alarms):
#   2.0.0  kept 10/10, removed 2/30   (baseline: calls nearly everything "suspicious")
#   2.1.0  kept  7/10, removed 19/30  REJECTED: the stated base rate made it dismiss attacks
#   2.2.0  2.0.0 + attack_likelihood (ranker key) + the coverage rule stated; no base rate
VALIDATED_AGAINST: tuple[str, ...] = ()
# APR-011 hard cap, enforced here in code (APR-003), coordinating (APR-023: bounds cost per
# alert for the operator, not a model gap). Out of budget -> escalate, never silence (APR-017).
MAX_TURNS = 6
MAX_SECONDS = 60.0

SYSTEM = (
    "You are a SOC analyst triaging one network alert that the detectors were unsure about. "
    "Call the tools to gather evidence, then answer with JSON only: "
    '{"classification": "benign|suspicious|malicious", "confidence": 0.0-1.0, '
    '"attack_likelihood": 0.0-1.0, '
    '"technique": "short name or empty", "recommended_action": "block_ip|alert_admin|log_only|escalate_human", '
    '"reasoning": "two sentences", '
    '"evidence": [{"tool": "tool name", "field": "field name", "value": "value as returned"}]}. '
    "Cite in evidence every fact your verdict relies on, copied exactly from tool output. "
    "attack_likelihood is your estimate that this alert is a real attack; it orders the "
    "analyst's queue. log_only means you are confident the alert is a false alarm, and it is "
    "accepted only after every offered tool has been called."
)


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class _Tools:
    """name -> (dashboard character, description, function). Built per alert."""

    def __init__(self, event: Event, whois_tool=None, dns_tool=None, rep_tool=None, port_tool=None):
        from ..tools.abuseipdb_tool import AbuseIPDBTool
        from ..tools.dns_tool import DNSTool
        from ..tools.port_db_tool import PortDBTool
        from ..tools.whois_tool import WHOISTool
        self.event = event
        self.signals: list[str] = []
        self._whois, self._dns = whois_tool or WHOISTool(), dns_tool or DNSTool()
        self._rep, self._port = rep_tool or AbuseIPDBTool(), port_tool or PortDBTool()
        ctx = event.context
        self.spec: dict[str, tuple[str, str, Callable[[], dict]]] = {
            "port_lookup": ("port_intel", "Service and MITRE technique for each targeted port.",
                            lambda: self._port.fetch(event.ports_targeted[:20])),
        }
        # External lookups exist only for public sources. The plan-holder (this code, not
        # the model) declares the ones it cannot run, with the reason (APR-017, APR-024).
        self.unavailable: dict[str, str] = {}
        if _is_public(event.src_ip):
            external = {
                "whois_lookup": ("whois", "Who owns the source address (typed facts).", self._whois_fn),
                "dns_lookup": ("dns", "Reverse DNS facts for the source address.", self._dns_fn),
                "reputation_lookup": ("reputation", "AbuseIPDB reputation of the source address.", self._rep_fn),
            }
            for name, entry in external.items():
                if ctx.get("replay"):
                    # A lookup today describes the address now, not at capture time.
                    self.unavailable[name] = "historical replay: live lookups would be anachronistic"
                elif name == "reputation_lookup" and not settings.abuseipdb_key and rep_tool is None:
                    self.unavailable[name] = "ABUSEIPDB_KEY not set"
                else:
                    self.spec[name] = entry
        if "flow" in ctx:
            self.spec["flow_stats"] = ("flow_stats", "Traffic statistics of the alert window.",
                                       lambda: ctx["flow"])
        if "ml" in ctx:
            self.spec["ml_assessment"] = ("ml_assessment", "ML detector: score (0-1, higher = more attack-like); pct_of_normal_windows_scoring_this_high (small = rare on normal traffic); the features furthest from normal.",
                                          lambda: ctx["ml"])
        if "history" in ctx:
            self.spec["host_history"] = ("host_history", "What this source did earlier (prior windows).",
                                         lambda: ctx["history"])

    def _fetch(self, tool, kind: str) -> dict:
        if not _is_public(self.event.src_ip):
            return {"scope": "private", "note": "internal address, not looked up externally"}
        raw = tool.fetch(self.event.src_ip)
        self.signals += untrusted.signals(raw)  # tripwire, kept for the policy gate
        if kind == "dns":
            return quarantine.dns(raw, self.event.src_ip)
        return getattr(quarantine, kind)(raw)

    def _whois_fn(self) -> dict:
        return self._fetch(self._whois, "whois")

    def _dns_fn(self) -> dict:
        return self._fetch(self._dns, "dns")

    def _rep_fn(self) -> dict:
        return self._fetch(self._rep, "reputation")

    def schemas(self) -> list[dict]:
        return [{"type": "function", "function": {"name": n, "description": d,
                                                  "parameters": {"type": "object", "properties": {}}}}
                for n, (_, d, _) in self.spec.items()]


def _gaps(tools: _Tools, outputs: dict[str, dict]) -> list[dict]:
    """APR-024: what was not examined, as facts recorded by code. An offered tool the model
    skipped or that failed blocks a dismissal; a source declared unavailable does not (the
    deployment cannot close it), but stays listed so the verdict reads as partial."""
    gaps = [{"gap": f"{n} not called", "action": f"call {n}", "blocks_dismissal": True}
            for n in tools.spec if n not in outputs]
    gaps += [{"gap": f"{n} failed", "action": f"retry {n}", "blocks_dismissal": True}
             for n, o in outputs.items() if n in tools.spec and (o.get("fallback") or o.get("error"))]
    gaps += [{"gap": f"{n} unavailable: {why}", "action": "investigate on live traffic"
              if why.startswith("historical") else "configure the service", "blocks_dismissal": False}
             for n, why in tools.unavailable.items()]
    return gaps


def _alert_summary(event: Event) -> dict:
    return {"event_type": event.event_type, "severity": event.severity,
            "ports_targeted": event.ports_targeted[:20], "frequency": event.frequency,
            "time_window_s": event.time_window_s,
            "source_scope": "public" if _is_public(event.src_ip) else "private",
            "detector_score": event.detector_score,
            **({"queue_attack_share": event.context["queue_attack_share"]}
               if "queue_attack_share" in event.context else {})}


def _matches(cited: Any, actual: Any) -> bool:
    if isinstance(actual, (int, float)) and not isinstance(actual, bool):
        try:
            return abs(float(cited) - float(actual)) <= 1e-6 * max(1.0, abs(float(actual)))
        except (TypeError, ValueError):
            return False
    return str(cited).strip().lower() == json.dumps(actual).strip('"').lower() or \
        str(cited).strip().lower() == str(actual).strip().lower()


def _lookup(obj: Any, field: str) -> tuple[bool, Any]:
    """Resolve 'a.b' or 'a' inside a tool output; ports keyed by number too."""
    cur = obj
    for part in str(field).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _check_evidence(evidence: Any, outputs: dict[str, dict]) -> tuple[int, int]:
    if not isinstance(evidence, list):
        return 0, 0
    supported = 0
    for e in evidence:
        if not isinstance(e, dict):
            continue
        out = outputs.get(str(e.get("tool")))
        found, actual = _lookup(out, e.get("field", "")) if out is not None else (False, None)
        supported += bool(found and _matches(e.get("value"), actual))
    return len(evidence), supported


def _confidence(raw: Any) -> float:
    try:
        c = float(raw)
    except (TypeError, ValueError):
        return 0.0
    return min(max(c, 0.0), 1.0) if c == c else 0.0


class InvestigatorAgent:
    name = "investigator"

    def __init__(self, on_agent_complete=None, **tools) -> None:
        self._on_agent = on_agent_complete
        self._tools_kw = tools

    def _emit(self, stage: str, data) -> None:
        if self._on_agent:
            self._on_agent(stage, data)

    def run(self, event: Event) -> InvestigatorResult:
        tools = _Tools(event, **self._tools_kw)
        messages: list[dict] = [{"role": "system", "content": untrusted.system(SYSTEM)},
                                {"role": "user", "content": "Alert: " + json.dumps(_alert_summary(event))}]
        outputs: dict[str, dict] = {}
        calls = tokens = 0
        verdict: dict | None = None
        err, budget_hit = "", ""
        deadline = time.monotonic() + MAX_SECONDS
        for turn in range(MAX_TURNS + 1):
            last = turn == MAX_TURNS
            left = deadline - time.monotonic()
            if left <= 0:
                err, budget_hit = f"time budget of {MAX_SECONDS:.0f} s used up", "time"
                break
            try:
                reply = llm_client.chat(messages, None if last else tools.schemas(), timeout=left)
            except Exception as e:  # unreachable model etc.: fail safe below
                if time.monotonic() >= deadline:
                    budget_hit = "time"
                err = f"LLM call failed: {e}"
                break
            calls += 1
            tokens += reply["usage"]["prompt"] + reply["usage"]["completion"]
            if reply["tool_calls"] and not last:
                messages.append({"role": "assistant", "content": reply["content"] or "",
                                 "tool_calls": [{"id": c["id"], "type": "function",
                                                 "function": {"name": c["name"], "arguments": c["arguments"]}}
                                                for c in reply["tool_calls"]]})
                for c in reply["tool_calls"]:
                    out = self._run_tool(tools, c["name"], outputs)
                    messages.append({"role": "tool", "tool_call_id": c["id"], "content": untrusted.wrap(out)})
                continue
            try:
                verdict = llm_client.parse_json(reply["content"])
            except llm_client.LLMOutputError as e:
                err = str(e)
            break

        gaps = _gaps(tools, outputs)
        coverage = "partial" if gaps else "complete"
        if verdict is None:
            if not err and not budget_hit:
                budget_hit = "turns"
            return InvestigatorResult(reasoning=err or "no verdict", recommended_action="escalate_human",
                                      auto_escalated=True, llm_error=True, agents_invoked=list(outputs),
                                      injection_signals=tools.signals, llm_calls=calls, tokens=tokens,
                                      coverage=coverage, gaps=gaps, budget_hit=budget_hit)
        cited, supported = _check_evidence(verdict.get("evidence"), outputs)
        action = verdict.get("recommended_action")
        cls = str(verdict.get("classification", "unknown")).strip().lower()
        result = InvestigatorResult(
            classification=cls if cls in VALID_CLASSES else "unknown",
            confidence=_confidence(verdict.get("confidence")),
            attack_likelihood=_confidence(verdict["attack_likelihood"]) if "attack_likelihood" in verdict else None,
            technique=str(verdict.get("technique", ""))[:120],
            agents_invoked=list(outputs),
            reasoning=str(verdict.get("reasoning", ""))[:1000],
            recommended_action=action if action in VALID_ACTIONS else "escalate_human",
            injection_signals=tools.signals, llm_calls=calls, tokens=tokens,
            evidence_cited=cited, evidence_supported=supported,
            coverage=coverage, gaps=gaps,
        )
        if result.confidence < settings.min_confidence_to_act or action not in VALID_ACTIONS:
            result.auto_escalated = True
            result.recommended_action = "escalate_human"
        return result

    def _run_tool(self, tools: _Tools, name: str, outputs: dict[str, dict]) -> dict:
        if name not in tools.spec:
            return {"error": f"unknown tool {name!r}"}
        if name in outputs:
            return outputs[name]
        character, _, fn = tools.spec[name]
        try:
            out = fn()
        except Exception as e:  # a tool failure never kills the investigation
            out = {"error": type(e).__name__, "fallback": True}
        outputs[name] = out
        self._emit("agent_report", AgentReport(agent_name=character, findings=out,
                                               fallback=bool(out.get("fallback")),
                                               injection_signals=list(tools.signals)))
        return out
