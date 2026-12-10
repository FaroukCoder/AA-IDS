# The agent is tested as filter and as ranker, under a fixed budget

As a filter the agent may silence uncertain alerts; as a ranker it only reorders the queue the
analyst reads (top N per day). Both are scored at equal analyst workload against the no-AI
ranking by ML score. Each alert gets at most 6 tool turns and 60 seconds, enforced in code; hitting
a limit escalates the alert to a human, never silences it (APR-011, APR-017).

**First result (Qwen 2.5, 2026-12-10).** The ranker role helps on a small queue (score band,
+25/day: 12 attacks vs 4) and the filter helps on the learned-rule queue (15 vs 4 at equal
workload). Both fail on the label-free queue: the agent dismissed all 8 port scans, citing the
ML score of 0.0, because no tool tells it why the alert was raised. The fix (a tool that reports
which detector raised the alert and what was unusual) is a tool change, so it ships only after
the dev gate, and its test is UNSW-NB15, never the CIC test days that revealed the gap.
