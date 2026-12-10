"""triage_eval.report on a hand-checkable toy run (no data, no LLM)."""
import json

from evaluation import triage_eval as t


def test_report_filter_ranker_and_no_ai_baselines(tmp_path, monkeypatch):
    monkeypatch.setattr(t, "RESULTS", str(tmp_path))
    monkeypatch.setattr(t, "CAPACITIES", (1,))
    setup = {"capture_days": 2, "attack_windows": 10,
             "strict": {"alerts": 6, "tp": 4}, "loose": {"alerts": 12, "tp": 7},
             "band": {"alerts": 6, "tp": 3}}
    (tmp_path / "triage_setup.json").write_text(json.dumps(setup))
    base = {"llm_error": False, "latency_s": 1.0, "llm_calls": 2, "tokens": 100,
            "evidence_cited": 2, "evidence_supported": 1, "cls": "x", "sets": ["band"]}
    rows = [  # id (src|window), y, ml_score, kept, agent class, confidence
        ("a1|0", 1, 0.9, True, "suspicious", 0.6), ("a2|0", 1, 0.2, True, "malicious", 0.9),
        ("a3|0", 1, 0.8, False, "benign", 0.9), ("b1|0", 0, 0.95, False, "benign", 0.8),
        ("b2|0", 0, 0.5, True, "suspicious", 0.5), ("b3|0", 0, 0.1, False, "benign", 0.95)]
    with open(tmp_path / "triage_v2_m.jsonl", "w") as fh:
        for i, y, s, k, c, conf in rows:
            fh.write(json.dumps({**base, "id": i, "y": y, "ml_score": s, "kept": k,
                                 "classification": c, "confidence": conf}) + "\n")
    out = t.report()
    llm = out["systems"]["band+v2_m"]
    assert llm["recall"] == 0.6                     # (4 strict + a1 + a2) / 10
    assert llm["alerts_per_day"] == 4.5             # (6 + 3 kept) / 2
    assert llm["attacks_kept"] == "2/3"
    assert llm["false_alarms_removed"] == "2/3"
    # no-AI filter keeps the top 3 scores: b1, a1, a3 -> 2 attacks
    assert out["systems"]["band_no_ai_matched_to_v2_m"] == {"alerts_per_day": 4.5, "recall": 0.6}
    assert llm["vs_no_ai"]["agent_only_caught"] == 1   # a2
    assert llm["vs_no_ai"]["score_only_caught"] == 1   # a3
    assert llm["citations_supported"] == "6/12"
    # Ranker, 1 extra alert a day: the agent puts a2 (malicious 0.9) first, the score puts b1 first.
    r = out["ranker"]["band+v2_m"]["+1/day"]
    assert r["attacks_in_budget_agent"] == 1 and r["attacks_in_budget_no_ai"] == 0


def test_risk_orders_verdicts():
    risk = lambda c, p: t._risk({"classification": c, "confidence": p})
    assert risk("malicious", 0.5) > risk("suspicious", 0.99) > risk("benign", 0.01)
    assert risk("benign", 0.2) > risk("benign", 0.9)  # an unsure "benign" ranks higher
    # prompt >= 2.1.0: the model's own attack likelihood is the key when present
    assert t._risk({"classification": "benign", "confidence": 0.9, "attack_likelihood": 0.7}) == 0.7
