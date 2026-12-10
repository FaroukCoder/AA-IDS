---
status: accepted (to build)
---
# A learned deferral rule picks which alerts go to the agent

Plain confidence thresholds are known to fail under label noise and distribution shift
(Jitkrittum et al. 2023), which is the normal state of intrusion data. The rule that sends an alert
to the agent is learned from features of the sentinel's output and fit on the calibration day
(Wednesday) only, then compared with the score band (strict-loose) at equal agent workload. It is
code (a fitted model), never the LLM deciding whether it should be consulted (APR-003).

**Considered:** the fixed score band only; kept as the baseline.
