"""Flow-level ML detector evaluation on public benchmarks.

    python -m evaluation.ml_eval unsw     # UNSW-NB15 official split (+ TTL ablation)
    python -m evaluation.ml_eval cic      # CIC-IDS2017 corrected: random + unseen-days split

Hyperparameters are fixed library defaults (no tuning on test data). Every
configuration runs over 5 seeds; results are mean ± std. Output: evaluation/results/.
"""
from __future__ import annotations

import json
import os
import platform
import sys
import time

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, roc_curve
from sklearn.model_selection import train_test_split

from .metrics import binary_metrics, recall_by_class

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
SEEDS = [0, 1, 2, 3, 4]


def _models(seed: int) -> dict:
    return {
        "random_forest": RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=seed),
        "lightgbm": lgb.LGBMClassifier(n_estimators=200, random_state=seed, verbose=-1, n_jobs=-1),
    }


def _for_rf(X):
    """RF needs numeric, NaN-free input: categories -> codes, NaN -> -1."""
    X = X.copy()
    for c in X.columns:
        if str(X[c].dtype) == "category":
            X[c] = X[c].cat.codes
    return X.fillna(-1)


def _tpr_at_fpr(y, score, target: float) -> float:
    fpr, tpr, _ = roc_curve(y, score)
    ok = fpr <= target
    return float(tpr[ok].max()) if ok.any() else 0.0


def _latency(model, X_one, reps: int = 200) -> dict:
    ts = []
    for _ in range(reps):
        t = time.perf_counter()
        model.predict_proba(X_one)
        ts.append((time.perf_counter() - t) * 1000)
    return {"p50_ms": round(float(np.percentile(ts, 50)), 3), "p95_ms": round(float(np.percentile(ts, 95)), 3)}


TARGET_FPR = 0.01  # operating point chosen on validation data, never on test


def _val_threshold(y_val, s_val, target_fpr: float = TARGET_FPR) -> float:
    """Smallest threshold whose FPR on the validation benign flows is <= target."""
    benign = np.sort(s_val[y_val == 0])
    if benign.size == 0:
        return 0.5
    k = int(np.floor(target_fpr * benign.size))  # benign flows allowed above threshold
    return float(np.nextafter(benign[benign.size - 1 - k], np.inf))


def _bootstrap_ci(y, pred, groups=None, reps: int = 500, seed: int = 0) -> dict:
    """95% percentile bootstrap CI of F1 and FPR.

    groups: cluster id per test flow (e.g. src/dst/minute). Flows of one attack
    session are correlated, so whole clusters are resampled; i.i.d. resampling of
    flows would give CIs that are too narrow. None -> i.i.d. over flows.
    """
    rng = np.random.default_rng(seed)
    y, pred = np.asarray(y, bool), np.asarray(pred, bool)
    g = np.arange(len(y)) if groups is None else np.unique(np.asarray(groups), return_inverse=True)[1]
    n_g = int(g.max()) + 1
    # Per-cluster confusion counts; a bootstrap sample is a weighted sum of clusters.
    cnt = np.stack([np.bincount(g, weights=(y & pred), minlength=n_g),
                    np.bincount(g, weights=(~y & pred), minlength=n_g),
                    np.bincount(g, weights=(~y & ~pred), minlength=n_g),
                    np.bincount(g, weights=(y & ~pred), minlength=n_g)], axis=1)
    f1s, fprs = [], []
    for _ in range(reps):
        w = np.bincount(rng.integers(0, n_g, n_g), minlength=n_g)
        tp, fp, tn, fn = w @ cnt
        f1s.append(2 * tp / (2 * tp + fp + fn) if tp else 0.0)
        fprs.append(fp / (fp + tn) if fp + tn else 0.0)
    q = lambda v: [round(float(np.percentile(v, 2.5)), 6), round(float(np.percentile(v, 97.5)), 6)]
    return {"f1_95ci": q(f1s), "fpr_95ci": q(fprs), "clusters": n_g,
            "resampling": "iid flows" if groups is None else "clustered"}


def evaluate(X_tr, y_tr, X_te, y_te, cls_te, groups_te=None) -> dict:
    out: dict = {"n_train": int(len(y_tr)), "n_test": int(len(y_te)),
                 "test_attack_share": round(float(np.mean(y_te)), 4), "models": {}}
    for name in ("random_forest", "lightgbm"):
        runs = []
        for seed in SEEDS:
            model = _models(seed)[name]
            a, b = (_for_rf(X_tr), _for_rf(X_te)) if name == "random_forest" else (X_tr, X_te)
            # 20% of TRAINING data is held out to pick the operating threshold.
            fit_i, val_i = train_test_split(np.arange(len(y_tr)), test_size=0.2,
                                            stratify=y_tr, random_state=seed)
            t0 = time.perf_counter()
            model.fit(a.iloc[fit_i], y_tr[fit_i])
            fit_s = time.perf_counter() - t0
            thr = _val_threshold(y_tr[val_i], model.predict_proba(a.iloc[val_i])[:, 1])
            t0 = time.perf_counter()
            score = model.predict_proba(b)[:, 1]
            infer_s = time.perf_counter() - t0
            pred = score >= 0.5
            m = binary_metrics(y_te, pred)
            m["at_val_threshold"] = {"threshold": thr, **binary_metrics(y_te, score >= thr)}
            m.update({
                "pr_auc": round(float(average_precision_score(y_te, score)), 6),
                "tpr_at_fpr_1e-2": round(_tpr_at_fpr(y_te, score, 1e-2), 6),
                "tpr_at_fpr_1e-3": round(_tpr_at_fpr(y_te, score, 1e-3), 6),
                "fit_s": round(fit_s, 2),
                "throughput_flows_per_s": round(len(y_te) / infer_s),
            })
            if seed == SEEDS[0]:
                m["bootstrap"] = _bootstrap_ci(y_te, pred, groups_te)
                m["at_val_threshold"]["bootstrap"] = _bootstrap_ci(y_te, score >= thr, groups_te)
                m["at_val_threshold"]["per_class"] = recall_by_class(cls_te, score >= thr)
                m["per_class"] = recall_by_class(cls_te, pred)
                m["single_flow_latency"] = _latency(model, b.iloc[:1])
                imp = getattr(model, "feature_importances_", None)
                if imp is not None:
                    top = np.argsort(imp)[::-1][:10]
                    m["top_features"] = [str(b.columns[i]) for i in top]
            runs.append(m)
            print(f"    {name} seed={seed} f1={m['f1']:.4f} fpr={m['fpr']:.4f} mcc={m['mcc']:.4f}", flush=True)
        keys = ["precision", "recall", "f1", "fpr", "mcc", "pr_auc", "tpr_at_fpr_1e-2", "tpr_at_fpr_1e-3"]
        summary = {k: {"mean": round(float(np.mean([r[k] for r in runs])), 6),
                       "std": round(float(np.std([r[k] for r in runs])), 6)} for k in keys}
        for k in ("precision", "recall", "f1", "fpr", "mcc"):
            vals = [r["at_val_threshold"][k] for r in runs]
            summary[f"valthr_{k}"] = {"mean": round(float(np.mean(vals)), 6),
                                      "std": round(float(np.std(vals)), 6)}
        out["models"][name] = {"summary": summary, "runs": runs}
    return out


def _env() -> dict:
    import sklearn
    return {"python": sys.version.split()[0], "sklearn": sklearn.__version__,
            "lightgbm": lgb.__version__, "machine": platform.processor(),
            "date": time.strftime("%Y-%m-%d")}


def run_unsw() -> dict:
    from .datasets import UNSW_TTL_FEATURES, load_unsw_nb15
    X, y, cls, split = load_unsw_nb15()
    tr, te = split == "train", split == "test"
    res = {"dataset": "UNSW-NB15 (official training-set -> testing-set)", "env": _env(), "experiments": {}}
    for label, cols in (("all_features", list(X.columns)),
                        ("no_ttl_features", [c for c in X.columns if c not in UNSW_TTL_FEATURES])):
        print(f"  UNSW {label}", flush=True)
        res["experiments"][label] = evaluate(X.loc[tr, cols], y[tr], X.loc[te, cols], y[te], cls[te])
    return res


def run_cic() -> dict:
    from .datasets import load_cicids2017
    X, y, cls, day, meta = load_cicids2017()
    # Bootstrap clusters: (src IP, dst IP, minute) ~ one session's correlated flows.
    minute = pd.to_datetime(meta["Timestamp"], format="mixed").dt.floor("min").astype(str)
    groups = (meta["Src IP"].astype(str) + "|" + meta["Dst IP"].astype(str) + "|" + minute).to_numpy()
    res = {"dataset": "CIC-IDS2017 improved (Liu, Engelen et al., CNS 2022); Attempted -> benign",
           "env": _env(), "class_counts": {str(k): int(v) for k, v in zip(*np.unique(cls, return_counts=True))},
           "experiments": {}}
    # (a) Random stratified 70/30 split: comparable to the literature, but optimistic
    #     (near-duplicate flows of one attack session land on both sides).
    idx = np.arange(len(y))
    tr_i, te_i = train_test_split(idx, test_size=0.3, stratify=cls, random_state=0)
    print("  CIC random_70_30", flush=True)
    res["experiments"]["random_70_30"] = evaluate(X.iloc[tr_i], y[tr_i], X.iloc[te_i], y[te_i], cls[te_i], groups[te_i])
    # (b) Unseen days: train Mon-Wed, test Thu-Fri. Thu/Fri attack families (web attacks,
    #     infiltration, botnet, port scan, DDoS) never appear in training -> novel-attack test.
    tr = np.isin(day, ["monday", "tuesday", "wednesday"])
    print("  CIC unseen_days (Mon-Wed -> Thu-Fri)", flush=True)
    res["experiments"]["unseen_days_mon_wed_to_thu_fri"] = evaluate(X[tr], y[tr], X[~tr], y[~tr], cls[~tr], groups[~tr])
    return res


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "unsw"
    os.makedirs(RESULTS, exist_ok=True)
    result = {"unsw": run_unsw, "cic": run_cic}[which]()
    path = os.path.join(RESULTS, f"ml_{which}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print("saved", path)
