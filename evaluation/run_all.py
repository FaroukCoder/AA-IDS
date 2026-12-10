"""The full triage experiment after `prepare`, in order, resumable (each run skips done alerts).

    py -m evaluation.run_all            # from the repo root; GPU runs take the shared lock

1. Qwen 2.5 7B on every deferred alert (band, learned, novel).
2. Qwen 4 on the Wednesday dev set at two thinking levels; ADR-0010 picks one.
3. Qwen 4 at that level on the band, then v1 on a 50-alert band sample (cost baseline),
   then Qwen 4 on the learned and novel sets.
4. report.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

from .ml_eval import RESULTS

Q25, Q4 = "qwen2.5:7b-instruct", "qwen4:35b-a3b"


def _run(args: list[str], log: str, effort: str = "") -> None:
    env = dict(os.environ, LLM_REASONING_EFFORT=effort)
    with open(os.path.join(RESULTS, log), "w", encoding="utf-8") as fh:
        subprocess.run([sys.executable, "-u", "-m", "evaluation.triage_eval", "run", *args],
                       env=env, stdout=fh, stderr=subprocess.STDOUT, check=True)


def _dev_score(effort: str) -> tuple[int, int]:
    tag = "qwen4_35b-a3b" + (f"_think-{effort}" if effort else "")
    with open(os.path.join(RESULTS, f"triage_v2_{tag}_dev_p2.0.0.jsonl"), encoding="utf-8") as fh:
        rows = [json.loads(l) for l in fh if l.strip()]
    return (sum(r["kept"] for r in rows if r["y"] == 1),
            sum(not r["kept"] for r in rows if r["y"] == 0))


def pick_level(none: tuple[int, int], default: tuple[int, int]) -> str:
    """ADR-0010: more dev attacks kept wins, then more false alarms removed; a tie -> "none"."""
    return "" if default > none else "none"


def main() -> None:
    _run(["--model", Q25], "run_test_qwen25.log")
    for effort in ("none", ""):
        _run(["--model", Q4, "--split", "dev"], f"run_dev_qwen4_{effort or 'default'}.log", effort)
    scores = {"none": _dev_score("none"), "default": _dev_score("")}
    level = pick_level(scores["none"], scores["default"])
    with open(os.path.join(RESULTS, "qwen4_level_pick.json"), "w", encoding="utf-8") as fh:
        json.dump({"dev_attacks_kept_and_false_alarms_removed": scores, "picked": level or "default"}, fh)
    _run(["--model", Q4, "--sets", "band"], "run_test_qwen4_band.log", level)
    _run(["--model", Q25, "--investigator", "v1", "--sets", "band", "--limit", "50"], "run_test_v1.log")
    _run(["--model", Q4, "--sets", "learned,novel"], "run_test_qwen4_rest.log", level)
    with open(os.path.join(RESULTS, "report.log"), "w", encoding="utf-8") as fh:
        subprocess.run([sys.executable, "-m", "evaluation.triage_eval", "report"], stdout=fh, check=True)


if __name__ == "__main__":
    assert pick_level((10, 2), (10, 2)) == "none"      # tie -> cheaper
    assert pick_level((9, 20), (10, 0)) == ""          # attacks kept decide first
    assert pick_level((10, 3), (10, 5)) == ""
    main()
