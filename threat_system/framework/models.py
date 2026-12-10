from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Event:
    event_id: str
    src_ip: str
    event_type: str
    ports_targeted: list[int] = field(default_factory=list)
    frequency: int = 0
    time_window_s: float = 0.0
    severity: str = "low"
    # Detection tier's confidence in [0, 1] (rules/ML). None = unknown, treated as
    # confident by the policy gate. Only alerts below the policy floor may be suppressed.
    detector_score: float | None = None
    # Evidence the detection tier already computed (flow stats, ML score, host history).
    # Read by the v2 investigator's tools; never free text from the network.
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentReport:
    agent_name: str
    findings: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    error: str = ""
    fallback: bool = False
    injection_signals: list[str] = field(default_factory=list)


@dataclass
class InvestigatorResult:
    classification: str = "unknown"
    confidence: float = 0.0
    technique: str = ""
    agents_invoked: list[str] = field(default_factory=list)
    reasoning: str = ""
    recommended_action: str = "log_only"
    auto_escalated: bool = False
    injection_signals: list[str] = field(default_factory=list)
    llm_error: bool = False   # set only by the orchestrator's fail-safe paths
    # v2 cost and faithfulness telemetry (measured, reported in evaluation/)
    llm_calls: int = 0
    tokens: int = 0
    evidence_cited: int = 0      # facts the verdict quotes from tool output
    evidence_supported: int = 0  # ...that match what the tool actually returned
    # APR-024 coverage-honest verdict: computed by code from what the tools returned,
    # never self-reported by the model. gaps: [{"gap", "action", "blocks_dismissal"}].
    coverage: str = ""           # "complete" | "partial" ("" = v1, not tracked)
    gaps: list[dict] = field(default_factory=list)
    budget_hit: str = ""         # "time" | "turns" when the per-alert budget ran out
    attack_likelihood: float | None = None  # v2 ranker key: the model's own estimate, per alert


@dataclass
class PolicyResult:
    decision: str = "ALLOW"
    original_action: str = ""
    final_action: str = ""
    reason: str = ""
    policy_file: str = ""


@dataclass
class ActionRecord:
    event_id: str = ""
    timestamp: str = ""
    llm_action: str = ""
    policy_decision: str = ""
    final_action: str = ""
    target: str = ""
    mode: str = "advisory"
    reversed: bool = False
