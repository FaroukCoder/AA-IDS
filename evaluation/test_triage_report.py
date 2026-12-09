"""triage_eval.report on a hand-checkable toy run (no data, no LLM)."""
import json

from evaluation import triage_eval as t


def test_report_counts_and_score_matched_baseline(tmp_path, monkeypatch):
    monkeypatch.setattr(t, "RESULTS", str(tmp_path))
    setup = {"capture_days": 2, "attack_windows": 10,
             "strict": {"alerts": 6, "tp": 4}, "loose": {"alerts": 12, "tp": 7},
             "band": {"alerts": 6, "tp": 3}}
    (tmp_path / "triage_setup.json").write_text(json.dumps(setup))
    base = {"llm_error": False, "latency_s": 1.0, "llm_calls": 2, "tokens": 100,
            "evidence_cited": 2, "evidence_supported": 1, "cls": "x"}
    rows = [  # id, y, ml_score, kept
        ("a1", 1, 0.9, True), ("a2", 1, 0.2, True), ("a3", 1, 0.8, False),
        ("b1", 0, 0.95, False), ("b2", 0, 0.5, True), ("b3", 0, 0.1, False)]
    with open(tmp_path / "triage_v2_m.jsonl", "w") as fh:
        for i, y, s, k in rows:
            fh.write(json.dumps({**base, "id": i, "y": y, "ml_score": s, "kept": k}) + "\n")
    out = t.report()["systems"]
    llm = out["loose+v2_m"]
    assert llm["recall"] == 0.6                     # (4 strict + a1 + a2) / 10
    assert llm["alerts_per_day"] == 4.5             # (6 + 3 kept) / 2
    assert llm["band_attacks_kept"] == "2/3"
    assert llm["band_false_alarms_removed"] == "2/3"
    # score_matched keeps the top 3 scores: b1, a1, a3 -> 2 attacks
    assert out["score_matched_to_v2_m"] == {"alerts_per_day": 4.5, "recall": 0.6}
    assert llm["vs_score_matched"]["llm_only_caught"] == 1   # a2
    assert llm["vs_score_matched"]["score_only_caught"] == 1  # a3
    assert llm["citations_supported"] == "6/12"
