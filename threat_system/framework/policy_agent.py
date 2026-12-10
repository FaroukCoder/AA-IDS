from __future__ import annotations
import json
import os
from typing import Any

from .models import InvestigatorResult, Event, PolicyResult

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class ConfigError(Exception):
    pass


class PolicyAgent:
    REQUIRED_KEYS = {
        "allowed_actions",
        "protected_ips",
        "min_severity_to_block",
        "require_human_approval_above",
        "min_confidence_to_act",
    }

    def __init__(self, policy_file: str = "default_policy.json") -> None:
        config_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config")
        policy_path = os.path.join(config_dir, policy_file)

        with open(policy_path, encoding="utf-8") as f:
            try:
                policy: dict[str, Any] = json.load(f)
            except json.JSONDecodeError as e:
                raise ConfigError(f"Malformed policy JSON in {policy_file}: {e}") from e

        missing = self.REQUIRED_KEYS - set(policy.keys())
        if missing:
            raise ConfigError(f"Policy file {policy_file} missing keys: {missing}")

        self._policy = policy
        self._policy_file = policy_file

    def check(self, result: InvestigatorResult, event: Event) -> PolicyResult:
        pr = self._never_silence_confident(self._decide(result, event), event)
        return self._no_dismissal_with_gaps(pr, result)

    def _no_dismissal_with_gaps(self, pr: PolicyResult, result: InvestigatorResult) -> PolicyResult:
        """APR-024 post-condition: "looked at half, found nothing" is not a dismissal. If the
        investigation skipped or lost evidence it could have had (a blocking gap, recorded by
        code, never by the model), log_only becomes an escalation. Coordinating (APR-023)."""
        blocking = [g["gap"] for g in result.gaps if g.get("blocks_dismissal")]
        if pr.final_action != "log_only" or not blocking:
            return pr
        return PolicyResult(
            decision="ESCALATE", original_action=pr.original_action, final_action="escalate_human",
            reason=f"dismissal with coverage gaps ({'; '.join(blocking)}) (was: {pr.reason})",
            policy_file=self._policy_file,
        )

    def _never_silence_confident(self, pr: PolicyResult, event: Event) -> PolicyResult:
        """Post-condition over every path above: an alert the detection tier is
        confident about (detector_score >= never_suppress_at_or_above) never ends as
        log_only, whatever the LLM said. Holds by construction, not by spotting the
        injection. No detector score means no proof the alert is weak -> confident."""
        floor = float(self._policy.get("never_suppress_at_or_above", 0.8))
        score = 1.0 if event.detector_score is None else event.detector_score
        if pr.final_action != "log_only" or score < floor:
            return pr
        final = "alert_admin" if "alert_admin" in self._policy["allowed_actions"] else "escalate_human"
        return PolicyResult(
            decision="ESCALATE",
            original_action=pr.original_action,
            final_action=final,
            reason=(f"detector_score={score:.2f} >= {floor}: the LLM may not silence this alert"
                    f" (was: {pr.reason})"),
            policy_file=self._policy_file,
        )

    def _decide(self, result: InvestigatorResult, event: Event) -> PolicyResult:
        allowed = self._policy["allowed_actions"]
        protected = self._policy["protected_ips"]
        min_sev_to_block = self._policy["min_severity_to_block"]
        require_human_above = self._policy["require_human_approval_above"]

        original_action = result.recommended_action

        # 1. BLOCK — source IP is protected: never act on it, but still tell a human.
        # Suppressing it would let anyone who spoofs a protected IP go unseen.
        if event.src_ip in protected:
            final = "alert_admin" if "alert_admin" in allowed else allowed[0]
            return PolicyResult(
                decision="BLOCK",
                original_action=original_action,
                final_action=final,
                reason=f"src_ip={event.src_ip} is a protected IP — no block, alert only",
                policy_file=self._policy_file,
            )

        # 2. ESCALATE — auto_escalated by orchestrator OR severity above threshold
        if result.auto_escalated:
            final = "escalate_human"
            if final not in allowed:
                final = allowed[0]
            return PolicyResult(
                decision="ESCALATE",
                original_action=original_action,
                final_action=final,
                reason="auto_escalated=True (confidence below threshold)",
                policy_file=self._policy_file,
            )

        # Unknown action or confidence below THIS policy's floor -> human review
        # (fail safe instead of raising and losing the event).
        min_conf = float(self._policy["min_confidence_to_act"])
        if original_action not in allowed or result.confidence < min_conf:
            final = "escalate_human" if "escalate_human" in allowed else allowed[0]
            return PolicyResult(
                decision="ESCALATE",
                original_action=original_action,
                final_action=final,
                reason=(f"action '{original_action}' not allowed"
                        if original_action not in allowed
                        else f"confidence={result.confidence:.2f} below min_confidence_to_act={min_conf}"),
                policy_file=self._policy_file,
            )

        # Taint gate: enrichment data contained instruction-like text, so the LLM
        # verdict may be attacker-steered. It may raise an alert but never silence one.
        if result.injection_signals and (
            original_action == "log_only" or result.classification.strip().lower() == "benign"
        ):
            final = "escalate_human" if "escalate_human" in allowed else allowed[0]
            return PolicyResult(
                decision="ESCALATE",
                original_action=original_action,
                final_action=final,
                reason=f"possible prompt injection in enrichment data: {result.injection_signals[:3]}",
                policy_file=self._policy_file,
            )

        if SEVERITY_ORDER.get(event.severity, 0) > SEVERITY_ORDER.get(require_human_above, 99):
            final = "escalate_human"
            if final not in allowed:
                final = allowed[0]
            return PolicyResult(
                decision="ESCALATE",
                original_action=original_action,
                final_action=final,
                reason=f"severity={event.severity} above require_human_approval_above={require_human_above}",
                policy_file=self._policy_file,
            )

        # 3. DOWNGRADE — LLM recommended block but severity below min_severity_to_block
        if (
            original_action == "block_ip"
            and SEVERITY_ORDER.get(event.severity, 0) < SEVERITY_ORDER.get(min_sev_to_block, 0)
        ):
            final = "alert_admin"
            if final not in allowed:
                final = allowed[0]
            return PolicyResult(
                decision="DOWNGRADE",
                original_action=original_action,
                final_action=final,
                reason=f"severity={event.severity} below min_severity_to_block={min_sev_to_block}",
                policy_file=self._policy_file,
            )

        # 4. ALLOW — all checks passed
        final = original_action
        if final not in allowed:
            raise ConfigError(
                f"Action '{final}' not in allowed_actions {allowed}"
            )
        return PolicyResult(
            decision="ALLOW",
            original_action=original_action,
            final_action=final,
            reason="All policy checks passed",
            policy_file=self._policy_file,
        )
