---
status: accepted; first result negative (2026-12-10)
---
# A learned deferral rule picks which alerts go to the agent

Plain confidence thresholds are known to fail under label noise and distribution shift
(Jitkrittum et al. 2023), which is the normal state of intrusion data. The rule that sends an alert
to the agent is learned from features of the sentinel's output and fit on the calibration day
(Wednesday) only, then compared with the score band (strict-loose) at equal agent workload. It is
code (a fitted logistic regression), never the LLM deciding whether it should be consulted
(APR-003).

**Result (CIC-IDS2017, Thu-Fri, 404 deferred alerts each):** the score band sends 68 attack windows
to the agent, the learned rule 32. Wednesday's missed attacks are slow DoS (Slowloris,
Slowhttptest, Heartbleed); the test days' are web brute force and botnet. A deferral rule trained
on attack labels learns the calibration day's attack family and does not transfer. Not tuned on
the test days afterwards (Arp et al. P5). Next candidate, to be designed on calibration data only:
a label-free deferral rule (novelty against benign traffic), which cannot overfit an attack family.

**Considered:** the fixed score band only; kept as the baseline, and it wins this round.
