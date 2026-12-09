"""Loaders for the public benchmark datasets. Each returns (X, y, cls, split) where
y = 1 for attack, cls = ground-truth class name, split = 'train'/'test' (or a day).

Identifier columns (IDs, IPs, ports of the client, timestamps) are always dropped:
they identify the attacker host / attack window and inflate scores (Arp et al. 2022).
"""
from __future__ import annotations

import glob
import os

import numpy as np
import pandas as pd

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
RAW = os.path.join(ROOT, "raw")
CACHE = os.path.join(ROOT, "cache")

# UNSW-NB15 TTL features encode the testbed's attacker hosts rather than behaviour
# (documented shortcut); used for the spurious-correlation ablation.
UNSW_TTL_FEATURES = ["sttl", "dttl", "ct_state_ttl"]


def load_unsw_nb15() -> tuple[pd.DataFrame, np.ndarray, np.ndarray, np.ndarray]:
    """Official UNSW-NB15 split: training-set (175,341) -> testing-set (82,332)."""
    d = os.path.join(RAW, "unsw_nb15")
    tr = pd.read_csv(os.path.join(d, "UNSW_NB15_training-set.csv"))
    te = pd.read_csv(os.path.join(d, "UNSW_NB15_testing-set.csv"))
    assert len(tr) == 175_341 and len(te) == 82_332, "not the official UNSW-NB15 split"
    df = pd.concat([tr.assign(_split="train"), te.assign(_split="test")], ignore_index=True)
    y = df["label"].to_numpy(dtype=np.int8)
    cls = df["attack_cat"].fillna("Normal").astype(str).str.strip().to_numpy()
    split = df["_split"].to_numpy()
    X = df.drop(columns=["id", "label", "attack_cat", "_split"])
    for c in ("proto", "service", "state"):
        X[c] = X[c].astype("category")
    return X, y, cls, split


# ── CIC-IDS2017 (corrected, Liu/Engelen et al., IEEE CNS 2022) ──────────────

CIC_ID_COLS = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp"]
CIC_DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]


def load_cicids2017(attempted_as_benign: bool = True) -> tuple[pd.DataFrame, np.ndarray, np.ndarray, np.ndarray, pd.DataFrame]:
    """Returns X, y, cls, day, meta (meta keeps IPs/ports/timestamps for Sentinel replay).

    attempted_as_benign: flows labelled '<attack> - Attempted' carry no attack payload
    (failed attempts); the dataset authors recommend not treating them as attacks.
    """
    os.makedirs(CACHE, exist_ok=True)
    pq = os.path.join(CACHE, "cicids2017_improved.parquet")
    if not os.path.exists(pq):
        parts = []
        for path in sorted(glob.glob(os.path.join(RAW, "cicids2017_improved", "**", "*.csv"), recursive=True)):
            day = next((d for d in CIC_DAYS if d in os.path.basename(path).lower()), None)
            assert day, f"cannot infer day from {path}"
            part = pd.read_csv(path, low_memory=False)
            part["_day"] = day
            parts.append(part)
        assert parts, "CIC-IDS2017 CSVs not found; run evaluation/download.py"
        df = pd.concat(parts, ignore_index=True)
        df.columns = [c.strip() for c in df.columns]
        df.to_parquet(pq)
    df = pd.read_parquet(pq)

    label = df["Label"].astype(str).str.strip()
    attempted = label.str.contains("Attempted", case=False)
    cls = np.where(attempted, "BENIGN (attempted)" if attempted_as_benign else label, label)
    cls = np.where(label.str.upper() == "BENIGN", "BENIGN", cls)
    y = np.where(np.char.startswith(cls.astype(str), "BENIGN"), 0, 1).astype(np.int8)

    meta = df[[c for c in ("Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol", "Timestamp") if c in df.columns]].copy()
    drop = [c for c in CIC_ID_COLS + ["Label", "Attempted Category", "_day"] if c in df.columns]
    X = df.drop(columns=drop).apply(pd.to_numeric, errors="coerce").astype(np.float32)
    X = X.replace([np.inf, -np.inf], np.nan)
    return X, y, cls, df["_day"].to_numpy(), meta
