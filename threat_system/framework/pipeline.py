from __future__ import annotations
from typing import Callable, Any

from .models import Event, ActionRecord, InvestigatorResult


class ThreatPipeline:
    """Detect -> (route) -> investigate -> policy gate -> advise.

    investigator: "v2" (one LLM calling typed tools) or "v1" (the original
    6-call multi-agent orchestrator, kept as the evaluation baseline).
    Routing: an alert whose detector_score is at or above the policy floor is not
    sent to the LLM at all; the gate would not let the LLM silence it anyway.
    """

    def __init__(
        self,
        policy_file: str = "default_policy.json",
        active_mode: bool = False,
        on_stage_complete: Callable[[str, Any], None] | None = None,
        investigator: str = "v2",
    ) -> None:
        from .policy_agent import PolicyAgent
        from .executor import ActionAdvisor

        # Pass the same callback into the investigator so it can emit
        # per-tool "agent_report" events to the visualizer.
        if investigator == "v1":
            from ..agents.orchestrator import OrchestratorAgent
            self.orchestrator = OrchestratorAgent(on_agent_complete=on_stage_complete)
        else:
            from ..agents.investigator import InvestigatorAgent
            self.orchestrator = InvestigatorAgent(on_agent_complete=on_stage_complete)
        self.policy_agent = PolicyAgent(policy_file)
        self.executor = ActionAdvisor(active_mode)
        self.on_stage = on_stage_complete
        self.floor = float(self.policy_agent._policy.get("never_suppress_at_or_above", 0.8))

    def investigate(self, event: Event) -> InvestigatorResult:
        s = event.detector_score
        if s is not None and s >= self.floor:
            return InvestigatorResult(
                classification="malicious", confidence=s, recommended_action="alert_admin",
                reasoning=f"Detector confident (score {s:.2f} >= {self.floor}); not sent to the LLM.")
        return self.orchestrator.run(event)

    def run_event(self, event: Event) -> ActionRecord:
        if self.on_stage:
            self.on_stage("event", event)

        result = self.investigate(event)
        if self.on_stage:
            self.on_stage("investigator_result", result)

        policy = self.policy_agent.check(result, event)
        if self.on_stage:
            self.on_stage("policy_result", policy)

        action = self.executor.execute(policy, result, event)
        if self.on_stage:
            self.on_stage("action_record", action)

        return action
