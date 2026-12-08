"""LLM tier as alert triage: does it remove Sentinel false alarms without losing attacks?

Input: Sentinel events on CIC-IDS2017 Thu-Fri with ground truth
(results/sentinel_cic_events.jsonl, written by sentinel_eval). A stratified sample
(per attack class + benign false alarms) runs through the production pipeline:
real tools, real LLM (response cache disabled), real policy gate.

Outcome per event: alert kept (final action != log_only) or suppressed.
Rates are re-weighted by stratum size to estimate window-level precision/recall
for Sentinel + LLM over the whole Thu-Fri alert population.

    python -m evaluation.llm_triage_eval [--per-class 15] [--benign 60]
"""
from __future__ import annotations

import argparse
import json
import os
import time

import numpy as np
import pandas as pd

from threat_system.agents.orchestrator import OrchestratorAgent
from threat_system.config.settings import settings
from threat_system.framework import llm_client
from threat_system.framework.models import Event
from threat_system.framework.policy_agent import PolicyAgent

from .ml_eval import RESULTS


def _sample(ev: pd.DataFrame, per_class: int, n_benign: int, seed: int) -> pd.DataFrame:
    parts = []
    for c, g in ev.groupby("cls"):
        n = n_benign if c == "BENIGN" else per_class
        parts.append(g.sample(min(n, len(g)), random_state=seed))
    return pd.concat(parts).reset_index(drop=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=15)
    ap.add_argument("--benign", type=int, default=60)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()
    settings.validate()
    llm_client._load_cache = lambda: {}
    llm_client._save_cache = lambda cache: None
    llm_client.call(system="Respond with valid JSON only.", user='Return {"ok": true}')  # pre-flight

    ev = pd.read_json(os.path.join(RESULTS, "sentinel_cic_events.jsonl"), lines=True)
    sample = _sample(ev, args.per_class, args.benign, args.seed)
    print(f"{len(ev)} sentinel events; sampled {len(sample)}: {sample['cls'].value_counts().to_dict()}", flush=True)

    rows = []
    for i, r in sample.iterrows():
        e = Event(**{**r["event"], "event_id": f"cic_{i}"})
        t0 = time.perf_counter()
        res = OrchestratorAgent().run(e)
        lat = time.perf_counter() - t0
        failed = "Failed:" in res.reasoning
        pol = PolicyAgent().check(res, e)
        rows.append({"cls": r["cls"], "y": int(r["y"]), "event_type": e.event_type, "src": e.src_ip,
                     "classification": res.classification, "confidence": res.confidence,
                     "llm_action": res.recommended_action, "final_action": pol.final_action,
                     "kept": pol.final_action != "log_only", "llm_error": failed,
                     "latency_s": round(lat, 2), "reasoning": res.reasoning[:300]})
        print(f"[{len(rows)}/{len(sample)}] {r['cls']:>22s} -> {pol.final_action:15s} "
              f"({res.classification}, {res.confidence:.2f}, {lat:.1f}s){' ERROR' if failed else ''}", flush=True)

    df = pd.DataFrame(rows)
    ok = df[~df["llm_error"]]
    att, ben = ok[ok["y"] == 1], ok[ok["y"] == 0]
    # Stratum weights: how many Sentinel events each sampled event stands for.
    pop = ev["cls"].value_counts()
    keep_rate = ok.groupby("cls")["kept"].mean()
    w_tp = sum(pop[c] * keep_rate[c] for c in keep_rate.index if c != "BENIGN")
    w_fp = pop.get("BENIGN", 0) * keep_rate.get("BENIGN", 0.0)
    out = {
        "model": settings.llm_model, "base_url": settings.llm_base_url, "temperature": 0,
        "date": time.strftime("%Y-%m-%d %H:%M"), "n": len(df), "llm_errors": int(df["llm_error"].sum()),
        "attack_retention": round(float(att["kept"].mean()), 4) if len(att) else None,
        "false_alarm_suppression": round(float(1 - ben["kept"].mean()), 4) if len(ben) else None,
        "human_escalation_share": round(float((ok["final_action"] == "escalate_human").mean()), 4),
        "latency_s": {"p50": float(ok["latency_s"].median()), "p95": float(ok["latency_s"].quantile(0.95)),
                      "mean": float(ok["latency_s"].mean())},
        "per_class_keep_rate": {c: round(float(v), 4) for c, v in keep_rate.items()},
        "population_estimate": {
            "sentinel_alerts": int(len(ev)), "sentinel_true_alerts": int((ev["y"] == 1).sum()),
            "after_llm_true_alerts": round(float(w_tp), 1), "after_llm_false_alerts": round(float(w_fp), 1),
            "precision_before": round(float((ev["y"] == 1).mean()), 4),
            "precision_after": round(float(w_tp / (w_tp + w_fp)), 4) if w_tp + w_fp else None,
        },
        "action_counts": ok.groupby(["y", "final_action"]).size().rename("n").reset_index().to_dict("records"),
        "runs": rows,
    }
    tag = settings.llm_model.replace("/", "_")
    path = os.path.join(RESULTS, f"llm_triage_{tag}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, default=str)
    print(json.dumps({k: out[k] for k in ("attack_retention", "false_alarm_suppression",
                                         "human_escalation_share", "latency_s", "population_estimate")}, indent=1))
    print("saved", path)


if __name__ == "__main__":
    main()
