"""RQ2: does the LLM tier let analysts catch more attacks for the same workload?

Setup (CIC-IDS2017 corrected; every threshold chosen on Wednesday, tested on Thu-Fri):
  strict   rules OR ML at <= 1% benign-window FPR (Wednesday). Today's calibrated tier.
  loose    rules OR "at least one RF tree votes attack". More attacks, more alerts.
           (The RF score moves in 0.01 steps and 94% of Wednesday's benign windows score
           exactly 0, so a 5% target is unreachable: it realises 1.2%. "Any vote" realises
           6.1% on Wednesday; both realised rates are written to triage_setup.json.)
  band     windows flagged by loose but not strict: the uncertain alerts.
  loose+LLM  strict alerts go straight to the analyst (detector_score 1.0, never sent
           to the LLM); band alerts (detector_score 0.5) go to the investigator, and
           only those it does not suppress reach the analyst.
The analyst workload is the number of alerts that reach a human. The claim under
test: loose+LLM catches more attack windows than strict at a similar workload.
Fairness control: loose+LLM also shows more alerts than strict, so it is compared with
score_matched, a no-LLM system that shows the same number of band alerts, picking the
highest ML scores. The LLM adds value only if it beats score_matched (paired exact
McNemar test on the band's attack windows).

    python -m evaluation.triage_eval prepare              # no LLM; writes the band file
    python -m evaluation.triage_eval run --model qwen4:35b-a3b [--investigator v2|v1] [--limit N]
    python -m evaluation.triage_eval report
Runs append one line per window and resume where they stopped.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import time

import numpy as np
import pandas as pd

from .ml_eval import RESULTS, _env

BAND_FILE = os.path.join(RESULTS, "triage_windows.jsonl")
HISTORY_WINDOWS = 60  # one hour of 60 s windows


# ── prepare ──────────────────────────────────────────────────────────────────

def _threshold(benign_scores: np.ndarray, fpr: float) -> float:
    s = np.sort(benign_scores)
    return float(np.nextafter(s[len(s) - 1 - int(np.floor(fpr * len(s)))], np.inf))


def _flow_evidence(X: pd.DataFrame, meta: pd.DataFrame, flows: np.ndarray) -> dict:
    def col(name):
        return X[name].iloc[flows].fillna(0).to_numpy() if name in X else np.zeros(len(flows))
    ports = pd.Series(meta["Dst Port"].iloc[flows].to_numpy())
    return {
        "flows": int(len(flows)),
        "distinct_dst_ports": int(ports.nunique()),
        "top_dst_ports": [int(p) for p in ports.value_counts().index[:3]],
        "rst_share": round(float((col("RST Flag Count") > 0).mean()), 3),
        "mean_duration_s": round(float(col("Flow Duration").mean() / 1e6), 3),
        "fwd_bytes": int(col("Total Length of Fwd Packet").sum()),
        "bwd_bytes": int(col("Total Length of Bwd Packet").sum()),
    }


def prepare() -> None:
    from .calibrated_eval import _fires, _quantile_threshold, window_stats, TARGET_WINDOW_FPR
    from .datasets import load_cicids2017
    from .ml_eval import _models
    from .sentinel_eval import _records

    X, y, cls, day, meta = load_cicids2017()
    idx = {d: np.flatnonzero(day == d) for d in np.unique(day)}
    cal_flows, test_flows = idx["wednesday"], np.r_[idx["thursday"], idx["friday"]]
    ws_cal = window_stats(_records(meta, X, cal_flows), y, cls)
    ws = window_stats(_records(meta, X, test_flows), y, cls)
    benign_cal = ws_cal[ws_cal["y"] == 0]
    per_rule = TARGET_WINDOW_FPR / 3
    rules = {"port_scan_ports": _quantile_threshold(benign_cal["ports10"].to_numpy(), per_rule),
             "spike_records": _quantile_threshold(benign_cal["recs10"].to_numpy(), per_rule),
             "failed_records": _quantile_threshold(benign_cal["failed30"].to_numpy(), per_rule)}

    # random_forest: the model calibrated_eval picks on Wednesday attack recall.
    model = _models(0)["random_forest"]
    fit = np.r_[idx["monday"], idx["tuesday"]]
    model.fit(X.iloc[fit], y[fit])
    score = np.zeros(len(y))
    for part in (cal_flows, test_flows):
        score[part] = model.predict_proba(X.iloc[part])[:, 1]
    win = lambda w: np.array([score[f].max() for f in w["flows"]])
    cal_benign = win(ws_cal)[(ws_cal["y"] == 0).to_numpy()]
    thr_strict, thr_loose = _threshold(cal_benign, TARGET_WINDOW_FPR), float(np.nextafter(0.0, 1.0))
    ws["ml_score"] = win(ws)
    rule = _fires(ws, rules)
    ws["strict"] = rule | (ws["ml_score"] >= thr_strict).to_numpy()
    ws["loose"] = rule | (ws["ml_score"] >= thr_loose).to_numpy()
    ws["band"] = ws["loose"] & ~ws["strict"]

    # Explanation for the analyst: the 3 most unusual of the model's top-10 features,
    # in the window's highest-scoring flow, against Wednesday's benign median.
    top10 = [X.columns[i] for i in np.argsort(model.feature_importances_)[::-1][:10]]
    benign_flows = cal_flows[y[cal_flows] == 0]
    med = X[top10].iloc[benign_flows].median()
    iqr = (X[top10].iloc[benign_flows].quantile(0.75) - X[top10].iloc[benign_flows].quantile(0.25)).replace(0, 1)
    rarity = lambda s: round(100 * float((cal_benign >= s).mean()), 2)  # % of normal windows this high

    ws = ws.sort_values(["src", "win"]).reset_index(drop=True)
    rows = []
    for src, g in ws.groupby("src", sort=False):
        wins, strict = g["win"].to_numpy(), g["strict"].to_numpy()
        for _, r in g.iterrows():
            if not r["band"]:
                continue
            prior = (wins < r["win"]) & (wins >= r["win"] - HISTORY_WINDOWS)
            f = r["flows"][np.argmax(score[r["flows"]])]
            z = ((X[top10].iloc[f] - med) / iqr).abs().sort_values(ascending=False)
            rows.append({
                "src": src, "win": int(r["win"]), "y": int(r["y"]), "cls": r["cls"],
                "flow": _flow_evidence(X, meta, r["flows"]),
                "ml": {"score": round(float(r["ml_score"]), 4),
                       "pct_of_normal_windows_scoring_this_high": rarity(r["ml_score"]),
                       "top_features": [{"feature": c, "value": round(float(X[c].iloc[f]), 3),
                                         "benign_median": round(float(med[c]), 3)} for c in z.index[:3]]},
                "history": {"prior_windows": int(prior.sum()), "prior_alerts": int((prior & strict).sum())},
            })
    with open(BAND_FILE, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    summary = {"env": _env(), "rules": rules, "ml_threshold_strict": thr_strict, "ml_threshold_loose": thr_loose,
               "wednesday_ml_window_fpr": {"strict": round(float((cal_benign >= thr_strict).mean()), 4),
                                           "loose": round(float((cal_benign >= thr_loose).mean()), 4)},
               "windows": int(len(ws)), "attack_windows": int(ws["y"].sum()),
               "strict": {"alerts": int(ws["strict"].sum()), "tp": int((ws["strict"] & (ws["y"] == 1)).sum())},
               "loose": {"alerts": int(ws["loose"].sum()), "tp": int((ws["loose"] & (ws["y"] == 1)).sum())},
               "band": {"alerts": int(ws["band"].sum()), "tp": int((ws["band"] & (ws["y"] == 1)).sum())},
               "capture_days": int(len(np.unique((ws["win"].to_numpy() * 60) // 86400))),
               "per_class_attack_windows": ws[ws["y"] == 1]["cls"].value_counts().to_dict(),
               "strict_tp_per_class": ws[ws["strict"] & (ws["y"] == 1)]["cls"].value_counts().to_dict()}
    with open(os.path.join(RESULTS, "triage_setup.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    print(json.dumps({k: summary[k] for k in ("strict", "loose", "band", "attack_windows")}))


# ── run ──────────────────────────────────────────────────────────────────────

def _event(r: dict):
    from threat_system.framework.models import Event
    return Event(event_id=f"{r['src']}|{r['win']}", src_ip=r["src"], event_type="ml_anomaly",
                 ports_targeted=r["flow"]["top_dst_ports"], frequency=r["flow"]["flows"],
                 time_window_s=60.0, severity="medium", detector_score=0.5,
                 context={"flow": r["flow"], "ml": r["ml"], "history": r["history"]})


def run(model: str, investigator: str, limit: int | None) -> None:
    os.environ["LLM_MODEL"] = model
    from threat_system.config.settings import settings
    settings.llm_model = model
    from threat_system.framework import llm_client
    from threat_system.framework.pipeline import ThreatPipeline
    from .gpu import gpu_job, wait_until_gpu_is_free

    llm_client.CACHE_PATH = os.devnull  # v1 caches responses; every call here must be real
    out = os.path.join(RESULTS, f"triage_{investigator}_{model.replace(':', '_').replace('/', '_')}.jsonl")
    done = set()
    if os.path.exists(out):
        with open(out, encoding="utf-8") as fh:
            done = {json.loads(l)["id"] for l in fh if l.strip()}
    with open(BAND_FILE, encoding="utf-8") as fh:
        rows = [json.loads(l) for l in fh]
    rng = np.random.default_rng(0)
    rows = [rows[i] for i in rng.permutation(len(rows))]  # a --limit run is a random sample
    if limit:
        rows = rows[:limit]
    pipe = ThreatPipeline(investigator=investigator)
    with gpu_job(model), open(out, "a", encoding="utf-8") as fh:
        for n, r in enumerate(rows):
            ev = _event(r)
            if ev.event_id in done:
                continue
            wait_until_gpu_is_free(model)
            t0 = time.perf_counter()
            res = pipe.investigate(ev)
            dt = time.perf_counter() - t0
            pol = pipe.policy_agent.check(res, ev)
            fh.write(json.dumps({
                "id": ev.event_id, "y": r["y"], "cls": r["cls"], "ml_score": r["ml"]["score"],
                "kept": pol.final_action != "log_only",
                "final_action": pol.final_action, "classification": res.classification,
                "confidence": res.confidence, "llm_error": res.llm_error, "latency_s": round(dt, 2),
                "llm_calls": res.llm_calls, "tokens": res.tokens, "tools": res.agents_invoked,
                "evidence_cited": res.evidence_cited, "evidence_supported": res.evidence_supported,
                "reasoning": res.reasoning[:400]}) + "\n")
            fh.flush()
            print(f"{n + 1}/{len(rows)} y={r['y']} kept={pol.final_action != 'log_only'} {dt:.1f}s", flush=True)


# ── report ───────────────────────────────────────────────────────────────────

def _mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the discordant counts."""
    from scipy.stats import binomtest
    return float(binomtest(b, b + c, 0.5).pvalue) if b + c else 1.0


def report() -> dict:
    with open(os.path.join(RESULTS, "triage_setup.json"), encoding="utf-8") as fh:
        setup = json.load(fh)
    days, attacks = setup["capture_days"], setup["attack_windows"]
    s_alerts, s_tp = setup["strict"]["alerts"], setup["strict"]["tp"]
    l_alerts, l_tp = setup["loose"]["alerts"], setup["loose"]["tp"]
    out = {"setup": setup, "systems": {
        "strict": {"alerts_per_day": round(s_alerts / days, 1), "recall": round(s_tp / attacks, 4)},
        "loose": {"alerts_per_day": round(l_alerts / days, 1), "recall": round(l_tp / attacks, 4)}}}
    for path in sorted(glob.glob(os.path.join(RESULTS, "triage_v*_*.jsonl"))):
        with open(path, encoding="utf-8") as fh:
            rs = [json.loads(l) for l in fh if l.strip()]
        n_band = setup["band"]["alerts"]
        if not rs:
            continue
        # A partial run is a random sample of the band: scale it to the whole band.
        w = n_band / len(rs)
        kept_tp = sum(r["kept"] and r["y"] == 1 for r in rs) * w
        kept_fp = sum(r["kept"] and r["y"] == 0 for r in rs) * w
        band_tp = sum(r["y"] == 1 for r in rs)
        lost_tp = sum((not r["kept"]) and r["y"] == 1 for r in rs)
        # score_matched: same number of kept band alerts, chosen by ML score alone.
        k = sum(r["kept"] for r in rs)
        # Ties (the RF score is coarse) keep run order, a label-blind random shuffle.
        top = {r["id"] for r in sorted(rs, key=lambda r: -r["ml_score"])[:k]}
        att = [r for r in rs if r["y"] == 1]
        b = sum(r["kept"] and r["id"] not in top for r in att)   # LLM right, score wrong
        c = sum(r["id"] in top and not r["kept"] for r in att)   # score right, LLM wrong
        matched_tp = sum(r["id"] in top for r in att) * w
        name = os.path.basename(path)[len("triage_"):-len(".jsonl")]
        cited = sum(r["evidence_cited"] for r in rs)
        out["systems"][f"score_matched_to_{name}"] = {
            "alerts_per_day": round((s_alerts + k * w) / days, 1),
            "recall": round((s_tp + matched_tp) / attacks, 4)}
        out["systems"][f"loose+{name}"] = {
            "band_windows_run": len(rs), "band_windows_total": n_band,
            "alerts_per_day": round((s_alerts + kept_tp + kept_fp) / days, 1),
            "recall": round((s_tp + kept_tp) / attacks, 4),
            "band_attacks_kept": f"{band_tp - lost_tp}/{band_tp}",
            "band_false_alarms_removed": f"{sum((not r['kept']) and r['y'] == 0 for r in rs)}/{sum(r['y'] == 0 for r in rs)}",
            "vs_score_matched": {"llm_only_caught": b, "score_only_caught": c,
                                 "mcnemar_exact_p": round(_mcnemar_exact(b, c), 4)},
            "llm_errors": sum(r["llm_error"] for r in rs),
            "latency_s_median": round(float(np.median([r["latency_s"] for r in rs])), 2),
            "llm_calls_mean": round(float(np.mean([r["llm_calls"] for r in rs])), 2),
            "tokens_mean": round(float(np.mean([r["tokens"] for r in rs])), 1),
            "citations_supported": f"{sum(r['evidence_supported'] for r in rs)}/{cited}",
        }
    with open(os.path.join(RESULTS, "triage_cic.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print(json.dumps(out["systems"], indent=2))
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("prepare")
    r = sub.add_parser("run")
    r.add_argument("--model", required=True)
    r.add_argument("--investigator", default="v2", choices=["v1", "v2"])
    r.add_argument("--limit", type=int)
    sub.add_parser("report")
    a = ap.parse_args()
    {"prepare": prepare, "report": report}.get(a.cmd, lambda: run(a.model, a.investigator, a.limit))()
