"""Flow -> capture.py record replay must match what the live sensor would log."""
import numpy as np
import pandas as pd

from evaluation.sentinel_eval import WINDOW_S, _records, run_sentinel


def _frames():
    meta = pd.DataFrame({
        "Src IP": ["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.1"],
        "Dst Port": [22, 80, 53, 443],
        "Protocol": [6, 6, 17, 6],                      # 3rd flow is UDP: invisible to capture.py
        "Timestamp": ["2017-07-07 10:00:00.000000", "2017-07-07 10:00:01.500000",
                      "2017-07-07 10:00:02.000000", "2017-07-07 10:01:05.000000"],
    })
    X = pd.DataFrame({"Flow Duration": [2_000_000, 0, 0, 0],   # microseconds
                      "SYN Flag Count": [1, 0, 1, 1], "RST Flag Count": [1, 0, 0, 0]})
    return meta, X


def test_records_mapping():
    meta, X = _frames()
    rec = _records(meta, X, np.arange(4))
    assert set(rec["flow"]) == {0, 1, 3}                    # UDP dropped
    f0 = rec[rec["flow"] == 0].sort_values("t")
    assert f0["status"].tolist() == ["SYN", "RST"]           # SYN at start, RST at end
    assert f0["t"].iloc[1] - f0["t"].iloc[0] == 2.0          # RST at start + duration
    assert rec.loc[rec["flow"] == 1, "status"].item() == "OTHER"  # mid-connection flow
    assert rec.loc[rec["flow"] == 3, "win"].item() == rec.loc[rec["flow"] == 0, "win"].iloc[0] + 1
    # absolute epoch seconds (guards the datetime64[us] vs [ns] unit bug)
    assert rec.loc[rec["flow"] == 1, "t"].item() == pd.Timestamp("2017-07-07 10:00:01.5").timestamp()


def test_window_ground_truth_and_firing():
    # 25 SYN flows in 25 s from one source -> failed_conn rule (>20 in 30 s) fires.
    n = 25
    t0 = pd.Timestamp("2017-07-07 10:00:00")
    meta = pd.DataFrame({"Src IP": ["10.0.0.9"] * n, "Dst Port": [22] * n, "Protocol": [6] * n,
                         "Timestamp": [(t0 + pd.Timedelta(seconds=i)).strftime("%Y-%m-%d %H:%M:%S.%f")
                                       for i in range(n)]})
    X = pd.DataFrame({"Flow Duration": [0] * n, "SYN Flag Count": [1] * n, "RST Flag Count": [0] * n})
    y = np.array([0] * (n - 1) + [1], dtype=np.int8)
    cls = np.array(["BENIGN"] * (n - 1) + ["SSH-Patator"])
    win = run_sentinel(_records(meta, X, np.arange(n)), y, cls)
    assert len(win) == 1 and WINDOW_S == 60
    row = win.iloc[0]
    assert row["fired"] == "failed_conn" and row["y"] == 1 and row["cls"] == "SSH-Patator"
