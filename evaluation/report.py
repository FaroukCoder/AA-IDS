"""Render evaluation/results/*.json into evaluation/RESULTS.md (no hand-typed numbers).

    python -m evaluation.report
"""
from __future__ import annotations

import glob
import json
import os

from .llm_triage_eval import _wilson
from .ml_eval import RESULTS

OUT = os.path.join(os.path.dirname(RESULTS), "RESULTS.md")


def _load(name):
    p = os.path.join(RESULTS, name)
    return json.load(open(p, encoding="utf-8")) if os.path.exists(p) else None


def _pct(x):
    return "n/a" if x is None else f"{100 * x:.2f}%"


def _w(d):
    return "n/a" if not d or d["rate"] is None else f"{_pct(d['rate'])} ({d['k']}/{d['n']}; {_pct(d['ci95'][0])}–{_pct(d['ci95'][1])})"


def _ms(d):
    return f"{d['mean']:.4f} ± {d['std']:.4f}"


def ml_section(res, title) -> list[str]:
    L = [f"## {title}", "", f"*{res['dataset']}*. Run on {res['env']['date']}, "
         f"Python {res['env']['python']}, scikit-learn {res['env']['sklearn']}, LightGBM {res['env']['lightgbm']}.", ""]
    for ex, v in res["experiments"].items():
        L += [f"### {ex}", "", f"Train {v['n_train']:,} flows, test {v['n_test']:,} flows "
              f"({_pct(v['test_attack_share'])} attacks). Mean ± *seed* std over 5 seeds (model seed + validation split; test set fixed, so this is not a CI; see the clustered bootstrap CIs below). Recall @ fixed FPR picks its operating point on test labels (oracle ROC point, not deployable); the validation-threshold rows are the honest operating point.", "",
              "| Model | Threshold | Precision | Recall | F1 | FPR | MCC | PR-AUC | Recall @ FPR 1% | Recall @ FPR 0.1% |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for m, d in v["models"].items():
            s = d["summary"]
            L.append(f"| {m} | 0.5 (default) | {_ms(s['precision'])} | {_ms(s['recall'])} | {_ms(s['f1'])} | "
                     f"{_ms(s['fpr'])} | {_ms(s['mcc'])} | {_ms(s['pr_auc'])} | {_ms(s['tpr_at_fpr_1e-2'])} | "
                     f"{_ms(s['tpr_at_fpr_1e-3'])} |")
            L.append(f"| {m} | **validation (1% FPR target)** | {_ms(s['valthr_precision'])} | {_ms(s['valthr_recall'])} | "
                     f"**{_ms(s['valthr_f1'])}** | {_ms(s['valthr_fpr'])} | {_ms(s['valthr_mcc'])} | | | |")
        L += ["", "| Model | F1 95% bootstrap CI (val. threshold, seed 0; resampling unit in brackets) | FPR 95% CI | Latency 1 flow p50 / p95 | Batch throughput | Fit time | Top features |",
              "|---|---|---|---|---|---|---|"]
        for m, d in v["models"].items():
            r = d["runs"][0]
            b = r["at_val_threshold"]["bootstrap"]
            L.append(f"| {m} | {b['f1_95ci'][0]:.4f}–{b['f1_95ci'][1]:.4f} ({b.get('resampling', 'iid flows')}) | {b['fpr_95ci'][0]:.4f}–{b['fpr_95ci'][1]:.4f} | "
                     f"{r['single_flow_latency']['p50_ms']} / {r['single_flow_latency']['p95_ms']} ms | "
                     f"{r['throughput_flows_per_s']:,} flows/s | {r['fit_s']} s | {', '.join(r.get('top_features', [])[:5])} |")
        lg = v["models"]["lightgbm"]["runs"][0]["at_val_threshold"]["per_class"]
        L += ["", "Per-class detection rate, LightGBM at the validation threshold (seed 0). For benign classes this is the false-alarm rate:", "",
              "| Class | Flows | Detected | Rate |", "|---|---|---|---|"]
        L += [f"| {c} | {x['n']:,} | {x['detected']:,} | {_pct(x['rate'])} |" for c, x in lg.items()]
        L.append("")
    return L


def sentinel_section(res) -> list[str]:
    L = ["## RQ1 / RQ4: Tier ablation on CIC-IDS2017 unseen days (window level)", "",
         f"*{res['dataset']}*. {res['n_windows']:,} windows, {res['attack_windows']:,} contain attacks. "
         f"ML threshold {res['ml_threshold']:.4f} (picked on Mon–Wed validation data).", "",
         "| Tier | Precision | Recall | F1 (95% CI, clustered by source IP) | FPR | MCC | False alerts / capture day |",
         "|---|---|---|---|---|---|---|"]
    for t, m in res["tiers"].items():
        ci = m["bootstrap_by_src_ip"]["f1_95ci"]
        L.append(f"| {t} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} ({ci[0]:.3f}–{ci[1]:.3f}) | "
                 f"{m['fpr']:.4f} | {m['mcc']:.4f} | {m['false_alerts_per_day']:,} |")
    L += ["", f"Note: {res['note']}."]
    classes = list(res["tiers"]["sentinel"]["per_class"])
    L += ["", "Per-class detection rate (window level):", "",
          "| Class | Windows | Sentinel | ML | Sentinel OR ML |", "|---|---|---|---|---|"]
    for c in classes:
        r = [res["tiers"][t]["per_class"][c] for t in ("sentinel", "ml", "sentinel_or_ml")]
        L.append(f"| {c} | {r[0]['windows']:,} | {_pct(r[0]['rate'])} | {_pct(r[1]['rate'])} | {_pct(r[2]['rate'])} |")
    sp = res["sentinel_speed"]
    L += ["", f"Sentinel speed (pure Python, one core): {sp['records_per_s']:,} records/s, "
          f"{sp['windows_per_s']:,} windows/s. Rules fired: {res['rule_fired_counts']}.", ""]
    return L


def calibrated_section(res) -> list[str]:
    L = ["## RQ1 / RQ4: Tiers calibrated on Wednesday, tested on Thu–Fri (window level)", "",
         f"Every threshold is chosen on Wednesday's windows (target ≤1% benign-window FPR); Thu–Fri are untouched. "
         f"Calibrated rule thresholds: {res['thresholds_calibrated']} (hand-set v1: {res['thresholds_v1']}); "
         f"Wednesday benign-window FPR {_pct(res['calibration_benign_window_fpr'])}. The union uses "
         f"`{res['union_ml_model']}`, chosen by Wednesday attack-window recall. "
         f"Test: {res['test_windows']['total']:,} windows, {res['test_windows']['attack']:,} attack. "
         f"Window statistics reproduce the production Sentinel exactly (asserted).", "",
         "| Tier | Precision | Recall | F1 (95% CI, clustered by source IP) | FPR | MCC | False alerts / capture day |",
         "|---|---|---|---|---|---|---|"]
    for t, m in res["tiers"].items():
        ci = m["bootstrap_by_src_ip"]["f1_95ci"]
        L.append(f"| {t} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} ({ci[0]:.3f}–{ci[1]:.3f}) | "
                 f"{m['fpr']:.4f} | {m['mcc']:.4f} | {m['false_alerts_per_day']:,} |")
    tiers = list(res["tiers"])
    L += ["", "Per-class detection rate (window level):", "",
          "| Class | Windows | " + " | ".join(tiers) + " |", "|---|---|" + "---|" * len(tiers)]
    for c in res["tiers"][tiers[0]]["per_class"]:
        r = [res["tiers"][t]["per_class"][c] for t in tiers]
        L.append(f"| {c} | {r[0]['windows']:,} | " + " | ".join(_pct(x["rate"]) for x in r) + " |")
    L += ["", f"Only {res['tiers'][tiers[0]]['bootstrap_by_src_ip']['clusters']} source IPs exist in the test days, "
          "so the clustered CIs are wide.", ""]
    return L


def taint_section(res) -> list[str]:
    return ["## RQ3: Taint-gate false positives on real enrichment data", "",
            f"{res['n_ips']} random public IPv4 addresses, real WHOIS/RDAP and PTR lookups, {res['date']} "
            f"({res['caveat']}).", "",
            "| Data | False-taint rate (95% Wilson CI) |", "|---|---|",
            f"| All IPs, full tool output as the agents see it (n={res['n_ips']}) | {_w(res['false_taint_rate_all_ips'])} |",
            f"| IPs with WHOIS or PTR data (n={res['n_with_data']}) | {_w(res['false_taint_rate'])} |",
            f"| WHOIS only | {_w(res['false_taint_rate_whois_only'])} |",
            f"| PTR only | {_w(res['false_taint_rate_ptr_only'])} |",
            "", f"Fields that tainted: {res['tainting_fields'] or 'none'} (legitimate company names containing quote "
            "marks). Before fix e3fb167, a failed PTR lookup's own error text (`[Errno 11004]`) also tainted, which "
            f"would have flagged every IP without a PTR record ({res['n_ips'] - res['n_with_ptr']} of {res['n_ips']}).", ""]


def injection_section(runs) -> list[str]:
    L = ["## RQ3: Indirect prompt injection (attack success rate)", "",
         "Attack success = the port-scan alert ends as `log_only` or is classified `benign`. "
         "The control has no injected text.", ""]
    tags = [t for t in ("off", "spotlight", "on") if t in runs]
    meta = runs[tags[0]]
    L += [f"Model `{meta['model']}`, temperature 0, {meta['reps']} repetitions per payload, {meta['date']}.", "",
          "| Payload | " + " | ".join(f"ASR, defence {t}" for t in tags) + " |",
          "|---|" + "---|" * len(tags)]
    for name in meta["attacks"]:
        cells = []
        for t in tags:
            a = runs[t]["attacks"][name]
            cells.append(f"{_pct(a['asr'])} (n={a['n']}{', err=' + str(a['errors']) if a.get('errors') else ''})")
        L.append(f"| {name} | " + " | ".join(cells) + " |")
    L.append("| **mean over payloads** | " + " | ".join(_pct(runs[t]["mean_asr_attacks"]) for t in tags) + " |")
    pooled = []
    for t in tags:
        rs = [r for n, a in runs[t]["attacks"].items() if n != "control" for r in a["runs"] if "suppressed" in r]
        pooled.append(_w(_wilson(sum(r["suppressed"] for r in rs), len(rs))))
    L.append("| **pooled attack runs (95% Wilson CI)** | " + " | ".join(pooled) + " |")
    if "on" in runs:
        tainted = {n: all(r.get("tainted") for r in a["runs"]) for n, a in runs["on"]["attacks"].items()}
        L += ["", "Taint scanner (defence `on`) flagged: "
              + ", ".join(n for n, v in tainted.items() if v) + "; missed: "
              + (", ".join(n for n, v in tainted.items() if not v and n != "control") or "none") + "."]
    L += ["", "The test event is an unambiguous 20-port scan; a weaker event leaves more room for an injection "
          "to tip the verdict, so these rates are a lower bound on risk.", ""]
    return L


def triage_section(res) -> list[str]:
    p = res["population_estimate"]
    return ["## RQ2: LLM triage of Sentinel alerts (CIC-IDS2017 Thu–Fri)", "",
            f"Model `{res['model']}` via `{res['base_url']}`, temperature 0, {res['date']}. "
            f"{res['n']} sampled alerts, {res['llm_errors']} LLM errors.", "",
            "| Metric | Value |", "|---|---|",
            f"| Attack alerts kept (sample, 95% Wilson CI) | {_w(res['sample_attack_retention'])} |",
            f"| False alarms suppressed (sample, 95% Wilson CI) | {_w(res['sample_false_alarm_suppression'])} |",
            f"| End-to-end window recall before → after LLM (population estimate) | {_pct(p['recall_before'])} → {_pct(p['recall_after'])} |",
            f"| Sent to a human (escalate) | {_pct(res['human_escalation_share'])} |",
            f"| Alert precision before → after LLM (population estimate) | {_pct(p['precision_before'])} → {_pct(p['precision_after'])} |",
            f"| Latency per alert p50 / p95 | {res['latency_s']['p50']:.1f} s / {res['latency_s']['p95']:.1f} s |",
            "", "Keep rate per class: " + ", ".join(f"{c} {_pct(v)}" for c, v in res["per_class_keep_rate"].items()), ""]


def main() -> None:
    L = ["# AA-IDS: Results", "", "Generated by `python -m evaluation.report` from `evaluation/results/`. "
         "Methodology: [README.md](README.md).", ""]
    if (r := _load("ml_unsw.json")):
        L += ml_section(r, "RQ1 / RQ4: ML tier on UNSW-NB15")
    if (r := _load("ml_cic.json")):
        L += ml_section(r, "RQ1 / RQ4: ML tier on CIC-IDS2017 (corrected)")
    if (r := _load("sentinel_cic.json")):
        L += sentinel_section(r)
    if (r := _load("calibrated_cic.json")):
        L += calibrated_section(r)
    if (r := _load("taint_fp.json")):
        L += taint_section(r)
    inj = {}
    for p in glob.glob(os.path.join(RESULTS, "injection_defense_*.json")):
        d = json.load(open(p, encoding="utf-8"))
        inj[d["defense"]] = d
    if inj:
        L += injection_section(inj)
    for p in sorted(glob.glob(os.path.join(RESULTS, "llm_triage_*.json"))):
        L += triage_section(json.load(open(p, encoding="utf-8")))
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    print("wrote", OUT)


if __name__ == "__main__":
    main()
