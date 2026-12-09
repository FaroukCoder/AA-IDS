"""Binary detection metrics used by every experiment, so all numbers are comparable."""
from __future__ import annotations

import math

import numpy as np


def binary_metrics(y_true, y_pred) -> dict:
    """y_true/y_pred: 1 = attack, 0 = benign."""
    t = np.asarray(y_true, dtype=bool)
    p = np.asarray(y_pred, dtype=bool)
    tp = int(np.sum(t & p))
    fp = int(np.sum(~t & p))
    tn = int(np.sum(~t & ~p))
    fn = int(np.sum(t & ~p))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(prec, 6),
        "recall": round(rec, 6),
        "f1": round(f1, 6),
        "fpr": round(fp / (fp + tn), 6) if fp + tn else 0.0,
        "mcc": round((tp * tn - fp * fn) / denom, 6) if denom else 0.0,
        "accuracy": round((tp + tn) / len(t), 6) if len(t) else 0.0,
    }


def recall_by_class(labels, y_pred) -> dict:
    """Detection rate per ground-truth class (for BENIGN it is the alert rate = FPR)."""
    labels = np.asarray(labels)
    p = np.asarray(y_pred, dtype=bool)
    out = {}
    for c in sorted(set(labels.tolist())):
        m = labels == c
        out[str(c)] = {"n": int(m.sum()), "detected": int(p[m].sum()),
                       "rate": round(float(p[m].mean()), 6)}
    return out


if __name__ == "__main__":
    m = binary_metrics([1, 1, 0, 0, 1], [1, 0, 0, 1, 1])
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (2, 1, 1, 1)
    assert m["precision"] == round(2 / 3, 6) and m["fpr"] == 0.5
    assert binary_metrics([0, 0], [0, 0])["mcc"] == 0.0
    r = recall_by_class(["A", "A", "B"], [1, 0, 1])
    assert r["A"]["rate"] == 0.5 and r["B"]["detected"] == 1
    print("metrics self-check ok")
