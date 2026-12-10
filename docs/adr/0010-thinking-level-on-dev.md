# Qwen 4's thinking level is chosen on the dev set, not by taste

Qwen 4 defaults to "high" thinking. A one-alert probe measured 16 s with thinking off, 20 s low and
26 s at the default, all inside the 60 s budget (model load, ~2 min, is excluded by an untimed
warm-up). Two levels go through the Wednesday dev set with prompt 2.0.0: "none" and the default.
Rule, fixed before the runs: pick the level that keeps more dev attacks; on a tie, the one that
removes more dev false alarms; on a tie, the cheaper ("none"). Thinking level is recorded in every
result row and file name.

**Result (2026-12-10).** "none" kept 9/10 dev attacks and removed 18/30 false alarms (median
10 s); the default kept 8/10 and removed 29/30 (median 18 s). By the rule, "none" is picked
(`evaluation/results/qwen4_level_pick.json`). The default would have been the better filter on
false alarms; the rule ranks a missed attack above any number of removed false alarms, on purpose.
