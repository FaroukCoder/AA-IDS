"""Calibrate every tier on a held-out training day, then test on unseen days.

Protocol (no test data touches any decision):
  fit ML        : Monday + Tuesday flows
  calibrate     : Wednesday windows. Rule thresholds and ML window threshold are set
                  so that each reaches <= 1% false-positive rate on BENIGN Wednesday windows
  test          : Thursday + Friday windows (attack families never seen before)

Variants reported side by side, all on identical Thu-Fri (src IP, 60 s) windows:
  sentinel_v1          original hand-set thresholds (10 ports / 100 records / 20 failed)
  sentinel_calibrated  thresholds from Wednesday
  ml_calibrated_<m>    RF / LightGBM, window score = max flow score, threshold from Wednesday
  calibrated_union     sentinel_calibrated OR the ML model with the best Wednesday attack recall

    python -m evaluation.calibrated_eval
"""
from __future__ import annotations

import json
import os

import numpy as np
import pandas as pd

from threat_system.framework.sentinel import Sentinel

from .datasets import load_cicids2017
from .metrics import binary_metrics
from .ml_eval import RESULTS, _bootstrap_ci, _env, _models
from .sentinel_eval import _alerts_per_day, _per_class, _records, run_sentinel

TARGET_WINDOW_FPR = 0.01
FAILED = {"SYN", "FAILED", "RESET", "RST", "FIN"}


def _max_distinct_in_window(t: np.ndarray, v: np.ndarray, w: float) -> int:
    best, lo, counts = 0, 0, {}
    hi = 0
    n = len(t)
    for i in range(n):  # window [i, end): same "t - t_i <= w" rule as Sentinel
        while hi < n and t[hi] - t[i] <= w:
            counts[v[hi]] = counts.get(v[hi], 0) + 1
            hi += 1
        best = max(best, len(counts))
        counts[v[i]] -= 1
        if counts[v[i]] == 0:
            del counts[v[i]]
    return best


def _max_count_in_window(t: np.ndarray, w: float) -> int:
    if len(t) == 0:
        return 0
    ends = np.searchsorted(t, t + w, side="right")
    return int((ends - np.arange(len(t))).max())


def window_stats(rec: pd.DataFrame, y: np.ndarray, cls: np.ndarray) -> pd.DataFrame:
    """Per (src, window): the statistic each Sentinel rule thresholds, plus ground truth."""
    keys = (rec["src"].astype(str) + "|" + rec["win"].astype(str)).to_numpy()
    b = np.flatnonzero(keys[1:] != keys[:-1]) + 1
    starts, ends = np.r_[0, b], np.r_[b, len(rec)]
    t, port = rec["t"].to_numpy(), rec["port"].to_numpy()
    failed = rec["status"].isin(FAILED).to_numpy()
    flow = rec["flow"].to_numpy()
    rows = []
    for a, z in zip(starts, ends):
        tt, pp, ff = t[a:z], port[a:z], failed[a:z]
        flows = np.unique(flow[a:z])
        att = cls[flows][y[flows] == 1]
        rows.append({"src": rec["src"].iat[a], "win": int(rec["win"].iat[a]), "flows": flows,
                     "ports10": _max_distinct_in_window(tt, pp, 10.0),
                     "recs10": _max_count_in_window(tt, 10.0),
                     "failed30": _max_count_in_window(tt[ff], 30.0),
                     "y": int(len(att) > 0),
                     "cls": pd.Series(att).mode().iat[0] if len(att) else "BENIGN"})
    return pd.DataFrame(rows)


def _fires(ws: pd.DataFrame, thr: dict) -> np.ndarray:
    return ((ws["ports10"] > thr["port_scan_ports"]) | (ws["recs10"] > thr["spike_records"])
            | (ws["failed30"] > thr["failed_records"])).to_numpy()


def _quantile_threshold(stat: np.ndarray, target: float) -> int:
    """Smallest integer t with mean(stat > t) <= target."""
    s = np.sort(stat)
    k = int(np.floor(target * len(s)))
    return int(s[len(s) - 1 - k]) if len(s) else 0


def main() -> None:
    X, y, cls, day, meta = load_cicids2017()
    idx = {d: np.flatnonzero(day == d) for d in np.unique(day)}
    cal_flows = idx["wednesday"]
    test_flows = np.r_[idx["thursday"], idx["friday"]]

    # ---- consistency proof: stats reproduce the production Sentinel exactly ----
    rec_test = _records(meta, X, test_flows)
    ws_test = window_stats(rec_test, y, cls)
    v1 = {"port_scan_ports": 10, "spike_records": 100, "failed_records": 20}
    prod = run_sentinel(rec_test, y, cls)
    assert (prod["fired"].notna().to_numpy() == _fires(ws_test, v1)).all(), \
        "window statistics disagree with the production Sentinel"

    # ---- calibrate rule thresholds on benign Wednesday windows ----
    ws_cal = window_stats(_records(meta, X, cal_flows), y, cls)
    benign_cal = ws_cal[ws_cal["y"] == 0]
    per_rule = TARGET_WINDOW_FPR / 3  # union bound: total <= 1%
    calibrated = {"port_scan_ports": _quantile_threshold(benign_cal["ports10"].to_numpy(), per_rule),
                  "spike_records": _quantile_threshold(benign_cal["recs10"].to_numpy(), per_rule),
                  "failed_records": _quantile_threshold(benign_cal["failed30"].to_numpy(), per_rule)}
    cal_fpr = float(_fires(benign_cal, calibrated).mean())

    # ---- ML: fit Mon+Tue, window threshold on Wednesday benign windows ----
    # Model choice is made on Wednesday too (attack-window recall at the calibrated
    # threshold), so no test-day information selects the model.
    fit = np.r_[idx["monday"], idx["tuesday"]]
    ws_test["sentinel_v1"] = _fires(ws_test, v1)
    ws_test["sentinel_calibrated"] = _fires(ws_test, calibrated)
    ml_info = {}
    for name, model in _models(0).items():
        model.fit(X.iloc[fit], y[fit])
        score = np.zeros(len(y))
        for part in (cal_flows, test_flows):
            score[part] = model.predict_proba(X.iloc[part])[:, 1]
        win_score = lambda ws: np.array([score[f].max() for f in ws["flows"]])
        cal_all = win_score(ws_cal)
        cal_ml = cal_all[(ws_cal["y"] == 0).to_numpy()]
        thr = float(np.nextafter(np.sort(cal_ml)[len(cal_ml) - 1 - int(np.floor(TARGET_WINDOW_FPR * len(cal_ml)))], np.inf))
        ml_info[name] = {"window_threshold": thr,
                         "wednesday_attack_window_recall": round(float((cal_all[(ws_cal["y"] == 1).to_numpy()] >= thr).mean()), 4)}
        ws_test[f"ml_calibrated_{name}"] = win_score(ws_test) >= thr
        print(name, ml_info[name], flush=True)
    chosen = max(ml_info, key=lambda k: ml_info[k]["wednesday_attack_window_recall"])
    ws_test["calibrated_union"] = ws_test["sentinel_calibrated"] | ws_test[f"ml_calibrated_{chosen}"]

    res = {"protocol": __doc__.split("Variants")[0].strip(), "env": _env(),
           "thresholds_v1": v1, "thresholds_calibrated": calibrated,
           "calibration_benign_window_fpr": round(cal_fpr, 4), "ml": ml_info, "union_ml_model": chosen,
           "calibration_windows": {"benign": int(len(benign_cal)), "attack": int(ws_cal["y"].sum())},
           "test_windows": {"total": int(len(ws_test)), "attack": int(ws_test["y"].sum())},
           "consistency_with_production_sentinel": "exact (asserted)", "tiers": {}}
    for col in ("sentinel_v1", "sentinel_calibrated", *[f"ml_calibrated_{m}" for m in ml_info], "calibrated_union"):
        res["tiers"][col] = {**binary_metrics(ws_test["y"], ws_test[col]),
                             "false_alerts_per_day": _alerts_per_day(ws_test, col),
                             "bootstrap_by_src_ip": _bootstrap_ci(ws_test["y"].to_numpy(), ws_test[col].to_numpy(),
                                                                  ws_test["src"].to_numpy()),
                             "per_class": _per_class(ws_test, col)}
        print(col, {k: res["tiers"][col][k] for k in ("precision", "recall", "f1", "fpr", "mcc",
                                                       "false_alerts_per_day")}, flush=True)
    print("calibrated thresholds", calibrated, "cal FPR", cal_fpr, "union uses", chosen)
    with open(os.path.join(RESULTS, "calibrated_cic.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    ev = ws_test[ws_test["sentinel_calibrated"]].copy()
    ev.drop(columns=["flows"]).to_json(os.path.join(RESULTS, "calibrated_cic_windows.jsonl"),
                                       orient="records", lines=True)
    print("saved", os.path.join(RESULTS, "calibrated_cic.json"))


if __name__ == "__main__":
    main()
