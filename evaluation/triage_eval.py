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


DEFER_FEATURES = ("ports10", "recs10", "failed30", "ml_score", "flows", "distinct_dst_ports", "rst_share",
                  "mean_duration_s", "fwd_bytes", "bwd_bytes", "prior_windows", "prior_alerts")
DEV_FILE = os.path.join(RESULTS, "triage_dev.jsonl")
DEV_SIZE = 40  # Wednesday regression set for prompt changes (APR-021); never a test day


def _sentinel_windows(X, meta, y, cls, flows, rules, score, thr_strict, thr_loose) -> pd.DataFrame:
    """Every (src, 60 s window) of one split with the sentinel's decision and the evidence
    the agent and the deferral rule read. Deterministic code (APR-003)."""
    from .calibrated_eval import _fires, window_stats
    from .sentinel_eval import _records
    ws = window_stats(_records(meta, X, flows), y, cls)
    ws["ml_score"] = [score[f].max() for f in ws["flows"]]
    rule = _fires(ws, rules)
    ws["strict"] = rule | (ws["ml_score"] >= thr_strict).to_numpy()
    ws["band"] = (rule | (ws["ml_score"] >= thr_loose).to_numpy()) & ~ws["strict"]
    ev = pd.DataFrame([_flow_evidence(X, meta, f) for f in ws["flows"]], index=ws.index)
    ws = pd.concat([ws, ev.drop(columns="flows")], axis=1)
    ws["n_flows"] = ev["flows"]
    ws = ws.sort_values(["src", "win"]).reset_index(drop=True)
    pw, pa = np.zeros(len(ws), int), np.zeros(len(ws), int)
    for _, g in ws.groupby("src", sort=False):
        wins, cum = g["win"].to_numpy(), np.r_[0, np.cumsum(g["strict"].to_numpy())]
        first = np.searchsorted(wins, wins - HISTORY_WINDOWS)  # windows in the prior hour
        here = np.arange(len(g))
        pw[g.index], pa[g.index] = here - first, cum[here] - cum[first]
    ws["prior_windows"], ws["prior_alerts"] = pw, pa
    return ws


def _defer_matrix(ws: pd.DataFrame) -> np.ndarray:
    m = ws.rename(columns={"n_flows": "flows_n"})
    cols = [("flows_n" if c == "flows" else c) for c in DEFER_FEATURES]
    v = m[cols].to_numpy(dtype=float)
    keep_linear = [cols.index("ml_score"), cols.index("rst_share")]
    logged = np.log1p(np.clip(v, 0, None))
    logged[:, keep_linear] = v[:, keep_linear]
    return logged


def _fit_deferral(ws_cal: pd.DataFrame):
    """ADR-0005: post-hoc learned deferral (Jitkrittum et al. 2023). Predicts, from the
    sentinel's own output, whether a window the strict sentinel let through is an attack.
    Fit on Wednesday only. A fitted model in code, never the LLM deciding on itself."""
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    open_ = ~ws_cal["strict"].to_numpy()
    model = make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=2000))
    model.fit(_defer_matrix(ws_cal)[open_], ws_cal["y"].to_numpy()[open_])
    return model


def _fit_novelty(ws_cal: pd.DataFrame):
    """ADR-0005, second candidate (designed 2026-12-10 after the learned rule failed to
    transfer, fixed before any test result): label-free deferral. An Isolation Forest over
    the same 12 features, fit on Wednesday's windows the strict sentinel let through, with
    no attack labels, so it cannot learn one attack family. Higher = more unusual."""
    from sklearn.ensemble import IsolationForest
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    open_ = ~ws_cal["strict"].to_numpy()
    return make_pipeline(StandardScaler(), IsolationForest(n_estimators=200, random_state=0)).fit(
        _defer_matrix(ws_cal)[open_])


def _row(r, X, med, iqr, top10, score, rarity) -> dict:
    f = r["flows"][np.argmax(score[r["flows"]])]
    z = ((X[top10].iloc[f] - med) / iqr).abs().sort_values(ascending=False)
    return {
        "src": r["src"], "win": int(r["win"]), "y": int(r["y"]), "cls": r["cls"],
        "sets": [k for k in ("band", "learned", "novel") if r.get(k)],
        "defer_score": round(float(r["defer_score"]), 5), "novelty": round(float(r["novelty"]), 5),
        "flow": {"flows": int(r["n_flows"]), "distinct_dst_ports": int(r["distinct_dst_ports"]),
                 "top_dst_ports": r["top_dst_ports"], "rst_share": r["rst_share"],
                 "mean_duration_s": r["mean_duration_s"], "fwd_bytes": int(r["fwd_bytes"]),
                 "bwd_bytes": int(r["bwd_bytes"])},
        "ml": {"score": round(float(r["ml_score"]), 4),
               "pct_of_normal_windows_scoring_this_high": rarity(r["ml_score"]),
               "top_features": [{"feature": c, "value": round(float(X[c].iloc[f]), 3),
                                 "benign_median": round(float(med[c]), 3)} for c in z.index[:3]]},
        "history": {"prior_windows": int(r["prior_windows"]), "prior_alerts": int(r["prior_alerts"])},
    }


def prepare() -> None:
    from .calibrated_eval import _quantile_threshold, window_stats, TARGET_WINDOW_FPR
    from .datasets import load_cicids2017
    from .ml_eval import _models
    from .sentinel_eval import _records

    X, y, cls, day, meta = load_cicids2017()
    idx = {d: np.flatnonzero(day == d) for d in np.unique(day)}
    cal_flows, test_flows = idx["wednesday"], np.r_[idx["thursday"], idx["friday"]]
    benign_cal = window_stats(_records(meta, X, cal_flows), y, cls)
    benign_cal = benign_cal[benign_cal["y"] == 0]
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
    cal_benign = np.array([score[f].max() for f in benign_cal["flows"]])
    thr_strict, thr_loose = _threshold(cal_benign, TARGET_WINDOW_FPR), float(np.nextafter(0.0, 1.0))

    ws_cal = _sentinel_windows(X, meta, y, cls, cal_flows, rules, score, thr_strict, thr_loose)
    ws = _sentinel_windows(X, meta, y, cls, test_flows, rules, score, thr_strict, thr_loose)

    # Deferral: the band (score rule) vs the learned rule at the SAME agent workload K.
    defer = _fit_deferral(ws_cal)
    for w in (ws_cal, ws):
        w["defer_score"] = defer.predict_proba(_defer_matrix(w))[:, 1]
    iso = _fit_novelty(ws_cal)
    for w in (ws_cal, ws):
        w["novelty"] = -iso.decision_function(_defer_matrix(w))
    k = int(ws["band"].sum())
    open_ = ws.index[~ws["strict"]]
    for name, key in (("learned", "defer_score"), ("novel", "novelty")):
        ws[name] = False
        ws.loc[ws.loc[open_, key].nlargest(k).index, name] = True

    # Explanation for the analyst: the 3 most unusual of the model's top-10 features,
    # in the window's highest-scoring flow, against Wednesday's benign median.
    top10 = [X.columns[i] for i in np.argsort(model.feature_importances_)[::-1][:10]]
    benign_flows = cal_flows[y[cal_flows] == 0]
    med = X[top10].iloc[benign_flows].median()
    iqr = (X[top10].iloc[benign_flows].quantile(0.75) - X[top10].iloc[benign_flows].quantile(0.25)).replace(0, 1)
    rarity = lambda s: round(100 * float((cal_benign >= s).mean()), 2)  # % of normal windows this high

    sent = ws[ws["band"] | ws["learned"] | ws["novel"]]
    with open(BAND_FILE, "w", encoding="utf-8") as fh:
        for _, r in sent.iterrows():
            fh.write(json.dumps(_row(r, X, med, iqr, top10, score, rarity)) + "\n")
    # APR-021 dev set: a fixed random sample of Wednesday's band, attacks included.
    wb = ws_cal[ws_cal["band"]]
    dev = pd.concat([wb[wb["y"] == 1].sample(min(10, int(wb["y"].sum())), random_state=0),
                     wb[wb["y"] == 0].sample(DEV_SIZE - min(10, int(wb["y"].sum())), random_state=0)])
    with open(DEV_FILE, "w", encoding="utf-8") as fh:
        for _, r in dev.iterrows():
            fh.write(json.dumps(_row(r, X, med, iqr, top10, score, rarity)) + "\n")

    coefs = defer.named_steps["logisticregression"].coef_[0]
    tp = lambda m: int((m & (ws["y"] == 1)).sum())
    summary = {"env": _env(), "rules": rules, "ml_threshold_strict": thr_strict, "ml_threshold_loose": thr_loose,
               "wednesday_ml_window_fpr": {"strict": round(float((cal_benign >= thr_strict).mean()), 4),
                                           "loose": round(float((cal_benign >= thr_loose).mean()), 4)},
               "windows": int(len(ws)), "attack_windows": int(ws["y"].sum()),
               "strict": {"alerts": int(ws["strict"].sum()), "tp": tp(ws["strict"])},
               "loose": {"alerts": int((ws["strict"] | ws["band"]).sum()), "tp": tp(ws["strict"] | ws["band"])},
               "band": {"alerts": int(ws["band"].sum()), "tp": tp(ws["band"])},
               "wednesday_band": {"alerts": int(ws_cal["band"].sum()),
                                  "tp": int((ws_cal["band"] & (ws_cal["y"] == 1)).sum())},
               "learned": {"alerts": int(ws["learned"].sum()), "tp": tp(ws["learned"]),
                           "overlap_with_band": int((ws["learned"] & ws["band"]).sum()),
                           "wednesday_fit": {"open_windows": int((~ws_cal["strict"]).sum()),
                                             "open_attacks": int((~ws_cal["strict"] & (ws_cal["y"] == 1)).sum())},
                           "coefficients": {f: round(float(c), 3) for f, c in zip(DEFER_FEATURES, coefs)}},
               "novel": {"alerts": int(ws["novel"].sum()), "tp": tp(ws["novel"]),
                         "overlap_with_band": int((ws["novel"] & ws["band"]).sum())},
               "dev": {"windows": int(len(dev)), "attacks": int(dev["y"].sum())},
               "capture_days": int(len(np.unique((ws["win"].to_numpy() * 60) // 86400))),
               "per_class_attack_windows": ws[ws["y"] == 1]["cls"].value_counts().to_dict(),
               "strict_tp_per_class": ws[ws["strict"] & (ws["y"] == 1)]["cls"].value_counts().to_dict(),
               "band_tp_per_class": ws[ws["band"] & (ws["y"] == 1)]["cls"].value_counts().to_dict(),
               "learned_tp_per_class": ws[ws["learned"] & (ws["y"] == 1)]["cls"].value_counts().to_dict(),
               "novel_tp_per_class": ws[ws["novel"] & (ws["y"] == 1)]["cls"].value_counts().to_dict()}
    with open(os.path.join(RESULTS, "triage_setup.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    print(json.dumps({k: summary[k] for k in ("strict", "band", "learned", "novel", "dev", "attack_windows")}, indent=1))


# ── run ──────────────────────────────────────────────────────────────────────

def _queue_attack_share() -> str:
    """Base rate the agent is told (APR-003: injected from its canonical source, the
    Wednesday calibration band, never a test day)."""
    with open(os.path.join(RESULTS, "triage_setup.json"), encoding="utf-8") as fh:
        b = json.load(fh)["wednesday_band"]
    return f"{b['tp']} of {b['alerts']} ({100 * b['tp'] / b['alerts']:.0f}%) on calibration traffic"


def _event(r: dict, share: str = ""):
    from threat_system.framework.models import Event
    return Event(event_id=f"{r['src']}|{r['win']}", src_ip=r["src"], event_type="ml_anomaly",
                 ports_targeted=r["flow"]["top_dst_ports"], frequency=r["flow"]["flows"],
                 time_window_s=60.0, severity="medium", detector_score=0.5,
                 context={"flow": r["flow"], "ml": r["ml"], "history": r["history"], "replay": True,
                          **({"queue_attack_share": share} if share else {})})


CHUNK = 25  # alerts per GPU-lock hold; the owner's nightly jobs share the lock


def run(model: str, investigator: str, limit: int | None, split: str = "test",
        sets: tuple[str, ...] = ("band", "learned", "novel")) -> None:
    os.environ["LLM_MODEL"] = model
    from threat_system.config.settings import settings
    settings.llm_model = model
    from threat_system.agents import investigator as inv
    from threat_system.framework import llm_client
    from threat_system.framework.pipeline import ThreatPipeline
    from .gpu import gpu_job, wait_until_gpu_is_free

    llm_client.CACHE_PATH = os.devnull  # v1 caches responses; every call here must be real
    src = DEV_FILE if split == "dev" else BAND_FILE
    out = _run_path(investigator, model, split, inv.PROMPT_VERSION if investigator == "v2" else "v1")
    done = set()
    if os.path.exists(out):
        with open(out, encoding="utf-8") as fh:
            done = {json.loads(l)["id"] for l in fh if l.strip()}
    with open(src, encoding="utf-8") as fh:
        rows = [json.loads(l) for l in fh]
    rng = np.random.default_rng(0)
    rows = [rows[i] for i in rng.permutation(len(rows))]  # a --limit run is a random sample
    rows = [r for r in rows if split == "dev" or set(r.get("sets", ["band"])) & set(sets)]
    if limit:
        rows = rows[:limit]
    share = ""  # prompt 2.1.0 told the agent the base rate; rejected on the dev set (ADR-0009)
    todo = [r for r in rows if _event(r).event_id not in done]
    pipe = ThreatPipeline(investigator=investigator)
    n = len(rows) - len(todo)
    with open(out, "a", encoding="utf-8") as fh:
        for c in range(0, len(todo), CHUNK):
            with gpu_job(model):
                # Load the model before the clock starts: loading a 36 GB model is not the
                # agent's time budget (MAX_SECONDS), it is the operator's start-up cost.
                llm_client.chat([{"role": "user", "content": "Reply with OK."}])
                for r in todo[c:c + CHUNK]:
                    ev = _event(r, share)
                    wait_until_gpu_is_free(model)
                    t0 = time.perf_counter()
                    res = pipe.investigate(ev)
                    dt = time.perf_counter() - t0
                    pol = pipe.policy_agent.check(res, ev)
                    n += 1
                    fh.write(json.dumps({
                        "id": ev.event_id, "y": r["y"], "cls": r["cls"], "ml_score": r["ml"]["score"],
                        "sets": r.get("sets", ["band"]), "defer_score": r.get("defer_score", 0.0),
                        "novelty": r.get("novelty", 0.0),
                        "kept": pol.final_action != "log_only",
                        "final_action": pol.final_action, "classification": res.classification,
                        "confidence": res.confidence, "attack_likelihood": getattr(res, "attack_likelihood", None),
                        "llm_error": res.llm_error, "latency_s": round(dt, 2),
                        "llm_calls": res.llm_calls, "tokens": res.tokens, "tools": res.agents_invoked,
                        "evidence_cited": res.evidence_cited, "evidence_supported": res.evidence_supported,
                        "coverage": getattr(res, "coverage", ""), "gaps": getattr(res, "gaps", []),
                        "budget_hit": getattr(res, "budget_hit", ""),
                        "model": model, "investigator": investigator,
                        "reasoning_effort": settings.llm_reasoning_effort,
                        "prompt_version": getattr(inv, "PROMPT_VERSION", "") if investigator == "v2" else "v1",
                        "reasoning": res.reasoning[:400]}) + "\n")
                    fh.flush()
                    print(f"{n}/{len(rows)} y={r['y']} kept={pol.final_action != 'log_only'} {dt:.1f}s", flush=True)
            time.sleep(5)  # let a job waiting on the GPU lock take its turn


def _run_path(investigator: str, model: str, split: str, version: str) -> str:
    """One file per model, split and prompt version, so a resumed run never mixes versions."""
    from threat_system.config.settings import settings
    tag = model.replace(":", "_").replace("/", "_")
    if settings.llm_reasoning_effort:
        tag += f"_think-{settings.llm_reasoning_effort}"
    return os.path.join(RESULTS, f"triage_{investigator}_{tag}{'_dev' if split == 'dev' else ''}_p{version}.jsonl")


# ── report ───────────────────────────────────────────────────────────────────

def _mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the discordant counts."""
    from scipy.stats import binomtest
    return float(binomtest(b, b + c, 0.5).pvalue) if b + c else 1.0


CAPACITIES = (25, 50, 100)  # extra alerts per day the analyst reads beyond the strict queue
RISK = {"malicious": 2.0, "suspicious": 1.0}


def _risk(r: dict) -> float:
    """Ranker key from the agent's verdict: malicious > suspicious > benign; within a class,
    more confident is riskier, except benign, where less confident is riskier."""
    if r.get("attack_likelihood") is not None:  # prompt >= 2.1.0 states it directly
        return float(r["attack_likelihood"])
    c = float(r.get("confidence") or 0.0)
    return RISK.get(r.get("classification"), 0.0) + (c if r.get("classification") in RISK else 1.0 - c)


def _day(r: dict) -> int:
    return int(r["id"].rsplit("|", 1)[1]) * 60 // 86400


def _filter(rs: list, n_set: int, setup: dict, base_key: str) -> tuple[dict, dict]:
    """Filter role: the agent may silence. Compared with a no-AI system that keeps the same
    number of alerts from the set, chosen by the sentinel's own score (base_key)."""
    days, attacks = setup["capture_days"], setup["attack_windows"]
    s_alerts, s_tp = setup["strict"]["alerts"], setup["strict"]["tp"]
    w = n_set / len(rs)  # a partial run is a random sample of the set: scale it up
    kept_tp = sum(r["kept"] and r["y"] == 1 for r in rs) * w
    kept_fp = sum(r["kept"] and r["y"] == 0 for r in rs) * w
    k = sum(r["kept"] for r in rs)
    # Ties (the RF score is coarse) keep run order, a label-blind random shuffle.
    top = {r["id"] for r in sorted(rs, key=lambda r: -r[base_key])[:k]}
    att = [r for r in rs if r["y"] == 1]
    b = sum(r["kept"] and r["id"] not in top for r in att)   # agent right, score wrong
    c = sum(r["id"] in top and not r["kept"] for r in att)   # score right, agent wrong
    cited = sum(r["evidence_cited"] for r in rs)
    agent = {
        "windows_run": len(rs), "windows_total": n_set,
        "alerts_per_day": round((s_alerts + kept_tp + kept_fp) / days, 1),
        "recall": round((s_tp + kept_tp) / attacks, 4),
        "attacks_kept": f"{sum(r['kept'] for r in att)}/{len(att)}",
        "false_alarms_removed": f"{sum((not r['kept']) and r['y'] == 0 for r in rs)}/{sum(r['y'] == 0 for r in rs)}",
        "vs_no_ai": {"agent_only_caught": b, "score_only_caught": c, "mcnemar_exact_p": round(_mcnemar_exact(b, c), 4)},
        "llm_errors": sum(bool(r["llm_error"]) for r in rs),
        "budget_hits": sum(bool(r.get("budget_hit")) for r in rs),
        "partial_coverage": sum(r.get("coverage") == "partial" for r in rs),
        "latency_s_median": round(float(np.median([r["latency_s"] for r in rs])), 2),
        "latency_s_p95": round(float(np.percentile([r["latency_s"] for r in rs], 95)), 2),
        "llm_calls_mean": round(float(np.mean([r["llm_calls"] for r in rs])), 2),
        "tokens_mean": round(float(np.mean([r["tokens"] for r in rs])), 1),
        "citations_supported": f"{sum(r['evidence_supported'] for r in rs)}/{cited}",
    }
    matched = {"alerts_per_day": round((s_alerts + k * w) / days, 1),
               "recall": round((s_tp + sum(r["id"] in top for r in att) * w) / attacks, 4)}
    return agent, matched


def _ranker(rs: list, n_set: int, setup: dict, base_key: str) -> dict:
    """Ranker role: the agent never silences, it only orders the set. The analyst reads the
    strict queue plus `cap` more alerts a day; count the set's attacks inside that budget,
    agent order vs the sentinel's own order (paired McNemar on attack windows)."""
    frac = len(rs) / n_set
    out = {}
    for cap in CAPACITIES:
        take = max(1, round(cap * frac))  # a partial run sees a proportional share of the day
        ai, no_ai = set(), set()
        for d in sorted({_day(r) for r in rs}):
            day = [r for r in rs if _day(r) == d]
            ai |= {r["id"] for r in sorted(day, key=lambda r: -_risk(r))[:take]}
            no_ai |= {r["id"] for r in sorted(day, key=lambda r: -r[base_key])[:take]}
        att = [r for r in rs if r["y"] == 1]
        b = sum(r["id"] in ai and r["id"] not in no_ai for r in att)
        c = sum(r["id"] in no_ai and r["id"] not in ai for r in att)
        out[f"+{cap}/day"] = {"attacks_in_budget_agent": sum(r["id"] in ai for r in att),
                              "attacks_in_budget_no_ai": sum(r["id"] in no_ai for r in att),
                              "of_attacks_in_set_run": len(att),
                              "mcnemar_exact_p": round(_mcnemar_exact(b, c), 4)}
    return out


def report() -> dict:
    with open(os.path.join(RESULTS, "triage_setup.json"), encoding="utf-8") as fh:
        setup = json.load(fh)
    days, attacks = setup["capture_days"], setup["attack_windows"]
    sys_ = {name: {"alerts_per_day": round(setup[name]["alerts"] / days, 1),
                   "recall": round(setup[name]["tp"] / attacks, 4)} for name in ("strict", "loose")}
    out = {"setup": setup, "systems": sys_, "ranker": {}}
    out["dev"] = {}
    for path in sorted(glob.glob(os.path.join(RESULTS, "triage_v*_*.jsonl"))):
        with open(path, encoding="utf-8") as fh:
            rows = [json.loads(l) for l in fh if l.strip()]
        name = os.path.basename(path)[len("triage_"):-len(".jsonl")]
        if "_dev_" in name or name.endswith("_dev"):  # APR-021 regression signal, Wednesday only
            att = [r for r in rows if r["y"] == 1]
            out["dev"][name] = {
                "prompt_versions": sorted({r.get("prompt_version", "") for r in rows}),
                "attacks_kept": f"{sum(r['kept'] for r in att)}/{len(att)}",
                "false_alarms_removed": f"{sum(not r['kept'] for r in rows if r['y'] == 0)}/{len(rows) - len(att)}",
                "llm_errors": sum(bool(r["llm_error"]) for r in rows),
                "budget_hits": sum(bool(r.get("budget_hit")) for r in rows),
                "partial_coverage": sum(r.get("coverage") == "partial" for r in rows),
                "latency_s_median": round(float(np.median([r["latency_s"] for r in rows])), 2)}
            continue
        for set_name, key in (("band", "ml_score"), ("learned", "defer_score"), ("novel", "novelty")):
            rs = [r for r in rows if set_name in r.get("sets", ["band"])]
            if not rs or set_name not in setup:
                continue
            agent, matched = _filter(rs, setup[set_name]["alerts"], setup, key)
            sys_[f"{set_name}+{name}"] = agent
            sys_[f"{set_name}_no_ai_matched_to_{name}"] = matched
            out["ranker"][f"{set_name}+{name}"] = _ranker(rs, setup[set_name]["alerts"], setup, key)
    with open(os.path.join(RESULTS, "triage_cic.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print(json.dumps({"systems": sys_, "ranker": out["ranker"], "dev": out["dev"]}, indent=2))
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("prepare")
    r = sub.add_parser("run")
    r.add_argument("--model", required=True)
    r.add_argument("--investigator", default="v2", choices=["v1", "v2"])
    r.add_argument("--split", default="test", choices=["test", "dev"])
    r.add_argument("--limit", type=int)
    r.add_argument("--sets", default="band,learned,novel", help="deferral sets to run, comma-separated")
    sub.add_parser("report")
    a = ap.parse_args()
    if a.cmd == "prepare":
        prepare()
    elif a.cmd == "run":
        run(a.model, a.investigator, a.limit, a.split, tuple(a.sets.split(",")))
    else:
        report()
