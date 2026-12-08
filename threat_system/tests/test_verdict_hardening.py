"""Malformed LLM verdicts must fail safe (escalate), never crash or skip the gate."""
from unittest.mock import patch

import pytest

from ..agents.orchestrator import OrchestratorAgent
from ..framework.models import Event, InvestigatorResult
from ..framework.policy_agent import PolicyAgent

EVENT = Event(event_id="e1", src_ip="203.0.113.9", event_type="port_scan",
              ports_targeted=[22, 80], frequency=15, time_window_s=5.0, severity="high")


def _run_with_verdict(verdict: dict):
    dispatch = {"agents_to_invoke": []}  # no agents: isolates the synthesis step
    with patch("threat_system.agents.orchestrator.llm_client.call", side_effect=[dispatch, verdict]):
        return OrchestratorAgent().run(EVENT)


@pytest.mark.parametrize("conf", ["high", None, float("nan"), float("inf"), [], "0.9x"])
def test_unparseable_confidence_escalates(conf):
    r = _run_with_verdict({"classification": "malicious", "confidence": conf,
                           "recommended_action": "block_ip"})
    assert r.auto_escalated and r.recommended_action == "escalate_human"


def test_confidence_is_clamped():
    r = _run_with_verdict({"confidence": 7, "recommended_action": "alert_admin"})
    assert r.confidence == 1.0 and r.recommended_action == "alert_admin"


def test_unknown_action_escalates():
    r = _run_with_verdict({"confidence": 0.99, "recommended_action": "rm -rf /"})
    assert r.recommended_action == "escalate_human" and r.auto_escalated


def test_numeric_string_confidence_accepted():
    r = _run_with_verdict({"confidence": "0.85", "recommended_action": "alert_admin"})
    assert r.confidence == 0.85 and not r.auto_escalated


def test_policy_unknown_action_escalates_instead_of_raising():
    res = InvestigatorResult(confidence=0.9, recommended_action="nuke")
    out = PolicyAgent().check(res, EVENT)
    assert out.decision == "ESCALATE" and out.final_action == "escalate_human"


def test_policy_enforces_its_own_min_confidence():
    # strict_policy.json sets 0.75; a 0.70 verdict passed the orchestrator's 0.60.
    res = InvestigatorResult(confidence=0.70, recommended_action="alert_admin")
    out = PolicyAgent("strict_policy.json").check(res, EVENT)
    assert out.decision == "ESCALATE"
