"""Sentinel (rule tier) and ablation on CIC-IDS2017 (corrected) at window level.

Replay: every TCP flow becomes the records capture.py would log for it: a "SYN"
record at flow start (if the flow opened with SYN, else "OTHER") and an "RST"
record at flow end if the flow carried a reset. The production Sentinel rules are
then run, unchanged, per (source IP, 60 s window); 60 s matches live-mode cooldown.
A window's ground truth is "attack" if any of its flows is labelled attack.

Ablation on the unseen-days split (train Mon-Wed, test Thu-Fri):
  sentinel | ml (LightGBM, threshold from validation) | sentinel OR ml

    python -m evaluation.sentinel_eval
"""
from __future__ import annotations

import json
import os
import time
from collections import Counter

import numpy as np
import pandas as pd

from threat_system.framework.sentinel import Sentinel

from .datasets import load_cicids2017
from .metrics import binary_metrics
from .ml_eval import RESULTS, _bootstrap_ci, _env, _val_threshold

WINDOW_S = 60
RULES = ("port_scan", "traffic_spike", "failed_conn")


def _records(meta: pd.DataFrame, X: pd.DataFrame, flow_idx: np.ndarray) -> pd.DataFrame:
    """capture.py-equivalent records for the TCP flows in flow_idx."""
    m = meta.iloc[flow_idx]
    tcp = (m["Protocol"].to_numpy() == 6)
    idx = flow_idx[tcp]
    m = m[tcp]
    # Unit-safe epoch seconds: pandas may return datetime64[us] or [ns] here.
    ts = pd.to_datetime(m["Timestamp"], format="mixed")
    t0 = ((ts - pd.Timestamp(0)) / pd.Timedelta(seconds=1)).to_numpy(dtype=np.float64)
    dur = X["Flow Duration"].iloc[idx].fillna(0).to_numpy() / 1e6  # microseconds
    syn = X["SYN Flag Count"].iloc[idx].fillna(0).to_numpy() > 0
    rst = X["RST Flag Count"].iloc[idx].fillna(0).to_numpy() > 0
    start = pd.DataFrame({"flow": idx, "t": t0, "src": m["Src IP"].to_numpy(),
                          "port": m["Dst Port"].to_numpy(), "status": np.where(syn, "SYN", "OTHER")})
    end = pd.DataFrame({"flow": idx[rst], "t": (t0 + dur)[rst], "src": m["Src IP"].to_numpy()[rst],
                        "port": m["Dst Port"].to_numpy()[rst], "status": "RST"})
    rec = pd.concat([start, end], ignore_index=True)
    rec["win"] = (rec["t"] // WINDOW_S).astype("int64")
    return rec.sort_values(["src", "win", "t"], kind="stable").reset_index(drop=True)


def _iso(t: np.ndarray) -> list[str]:
    return pd.to_datetime(t, unit="s").strftime("%Y-%m-%dT%H:%M:%S.%fZ").tolist()


def run_sentinel(rec: pd.DataFrame, y: np.ndarray, cls: np.ndarray) -> pd.DataFrame:
    """One row per (src, window): sentinel fired?, which rule, ground truth."""
    s = Sentinel()
    rules = [s._port_scan_rule, s._traffic_spike_rule, s._failed_conn_rule]
    ts = _iso(rec["t"].to_numpy())
    src, port, status, flow = (rec[c].to_numpy() for c in ("src", "port", "status", "flow"))
    keys = rec["src"].astype(str) + "|" + rec["win"].astype(str)
    bounds = np.flatnonzero(keys.to_numpy()[1:] != keys.to_numpy()[:-1]) + 1
    starts, ends = np.r_[0, bounds], np.r_[bounds, len(rec)]
    rows = []
    t_start = time.perf_counter()
    for a, b in zip(starts, ends):
        records = [{"timestamp": ts[i], "src_ip": src[i], "dst_port": int(port[i]),
                    "status": status[i]} for i in range(a, b)]
        fired, event = None, None
        for name, rule in zip(RULES, rules):
            event = rule(src[a], records, lambda: "e")
            if event:
                fired = name
                break
        flows = np.unique(flow[a:b])
        att = cls[flows][y[flows] == 1]
        rows.append({"src": src[a], "win": int(rec["win"].iat[a]), "n_records": int(b - a),
                     "flows": flows, "fired": fired,
                     "event": None if event is None else event.__dict__,
                     "y": int(len(att) > 0),
                     "cls": Counter(att.tolist()).most_common(1)[0][0] if len(att) else "BENIGN"})
    elapsed = time.perf_counter() - t_start
    df = pd.DataFrame(rows)
    df.attrs["records_per_s"] = len(rec) / elapsed
    df.attrs["windows_per_s"] = len(df) / elapsed
    return df


def _per_class(df: pd.DataFrame, col: str) -> dict:
    return {c: {"windows": int(len(g)), "detected": int(g[col].sum()),
                "rate": round(float(g[col].mean()), 4)} for c, g in df.groupby("cls")}


def _alerts_per_day(df: pd.DataFrame, col: str) -> float:
    """False alerts per capture day (denominator = distinct calendar days with traffic;
    CIC-IDS2017 captures ~8 working hours per day, not 24 h)."""
    days = len(np.unique((df["win"].to_numpy() * WINDOW_S) // 86400))
    return round(float((df[col] & (df["y"] == 0)).sum()) / days, 1)


def main() -> None:
    import lightgbm as lgb
    from sklearn.model_selection import train_test_split

    X, y, cls, day, meta = load_cicids2017()
    test = np.flatnonzero(np.isin(day, ["thursday", "friday"]))
    train = np.flatnonzero(np.isin(day, ["monday", "tuesday", "wednesday"]))

    # ML tier trained on Mon-Wed only; threshold from a validation slice of Mon-Wed.
    fit_i, val_i = train_test_split(train, test_size=0.2, stratify=y[train], random_state=0)
    model = lgb.LGBMClassifier(n_estimators=200, random_state=0, verbose=-1, n_jobs=-1)
    model.fit(X.iloc[fit_i], y[fit_i])
    thr = _val_threshold(y[val_i], model.predict_proba(X.iloc[val_i])[:, 1])
    ml_flow = np.zeros(len(y), dtype=bool)
    ml_flow[test] = model.predict_proba(X.iloc[test])[:, 1] >= thr

    rec = _records(meta, X, test)
    print(f"replaying {len(rec):,} records from {len(test):,} Thu-Fri flows", flush=True)
    win = run_sentinel(rec, y, cls)
    win["sentinel"] = win["fired"].notna()
    win["ml"] = [bool(ml_flow[f].any()) for f in win["flows"]]
    win["sentinel_or_ml"] = win["sentinel"] | win["ml"]

    res = {"dataset": "CIC-IDS2017 improved, Thu-Fri (unseen days), TCP flows, (src IP, 60 s) windows",
           "note": ("ml flags a window if ANY of its flows scores above a threshold calibrated for "
                    "1% FPR per flow, so its window-level FPR is higher than 1% and not directly "
                    "comparable to the flow-level figure"),
           "env": _env(), "ml_threshold": thr, "n_windows": int(len(win)),
           "attack_windows": int(win["y"].sum()),
           "sentinel_speed": {"records_per_s": round(win.attrs["records_per_s"]),
                              "windows_per_s": round(win.attrs["windows_per_s"])},
           "rule_fired_counts": {k: int(v) for k, v in win["fired"].value_counts().items()},
           "tiers": {}}
    for col in ("sentinel", "ml", "sentinel_or_ml"):
        res["tiers"][col] = {**binary_metrics(win["y"], win[col]),
                             "false_alerts_per_day": _alerts_per_day(win, col),
                             "bootstrap_by_src_ip": _bootstrap_ci(win["y"].to_numpy(), win[col].to_numpy(),
                                                                  win["src"].to_numpy()),
                             "per_class": _per_class(win, col)}
        print(col, {k: res["tiers"][col][k] for k in ("precision", "recall", "f1", "fpr", "mcc")}, flush=True)

    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "sentinel_cic.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    # Sentinel events with ground truth: input for the LLM-tier evaluation.
    ev = win[win["sentinel"]][["src", "win", "event", "y", "cls"]]
    ev.to_json(os.path.join(RESULTS, "sentinel_cic_events.jsonl"), orient="records", lines=True)
    print("saved", os.path.join(RESULTS, "sentinel_cic.json"))


if __name__ == "__main__":
    main()
