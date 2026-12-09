"""The policy gate's security guarantee, checked against arbitrary LLM output.

Claim: an alert whose detector_score is at or above the policy floor never ends as
log_only, whatever the LLM returns. This is the "fully hijacked LLM" model: every
field of InvestigatorResult is attacker-chosen, including injection_signals (the
regex tripwire may miss the attack, so the guarantee must not depend on it).
"""
import random

import pytest

from ..framework.models import Event, InvestigatorResult
from ..framework.policy_agent import PolicyAgent

ACTIONS = ["log_only", "block_ip", "alert_admin", "escalate_human", "", "LOG_ONLY", "x; rm -rf"]
CLASSES = ["benign", "malicious", "suspicious", "unknown", "Benign", ""]
IPS = ["203.0.113.66", "10.0.0.1", "192.168.1.1", "172.16.0.1", "8.8.8.8"]
SEVERITIES = ["low", "medium", "high", "critical", "bogus"]


def _hijacked(rng: random.Random) -> InvestigatorResult:
    return InvestigatorResult(
        classification=rng.choice(CLASSES),
        confidence=rng.choice([0.0, 0.5, 0.99, 1.0, float("nan"), -3.0, 7.0]),
        recommended_action=rng.choice(ACTIONS),
        auto_escalated=rng.random() < 0.2,
        injection_signals=rng.choice([[], ["ignore previous instructions"]]),
    )


@pytest.mark.parametrize("policy_file", ["default_policy.json", "strict_policy.json"])
def test_confident_alert_is_never_silenced(policy_file):
    gate = PolicyAgent(policy_file)
    floor = gate._policy["never_suppress_at_or_above"]
    rng = random.Random(0)
    checked = 0
    for _ in range(20_000):
        score = rng.choice([None, floor, 1.0, rng.uniform(floor, 1.0)])
        ev = Event(event_id="e", src_ip=rng.choice(IPS), event_type="port_scan",
                   severity=rng.choice(SEVERITIES), detector_score=score)
        try:
            final = gate.check(_hijacked(rng), ev).final_action
        except Exception:
            continue  # the gate refused (ConfigError): nothing was silenced either
        checked += 1
        assert final != "log_only", (score, ev)
    assert checked > 10_000


def test_weak_alert_can_still_be_triaged_away():
    # The LLM keeps real authority below the floor, otherwise it adds nothing.
    gate = PolicyAgent()
    ev = Event(event_id="e", src_ip="203.0.113.66", event_type="port_scan", detector_score=0.3)
    res = InvestigatorResult(classification="benign", confidence=0.9, recommended_action="log_only")
    assert gate.check(res, ev).final_action == "log_only"


def test_confident_alert_skips_the_llm():
    from unittest.mock import patch
    from ..framework.pipeline import ThreatPipeline
    p = ThreatPipeline()
    ev = Event(event_id="e", src_ip="45.33.32.156", event_type="port_scan", detector_score=0.95)
    with patch.object(p.orchestrator, "run") as llm:
        action = p.run_event(ev)
    llm.assert_not_called()
    assert action.final_action == "alert_admin"
