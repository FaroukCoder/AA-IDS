# A prompt version ships only if it does not regress on the Wednesday dev set

Each investigator prompt version is run on the same 40 Wednesday alerts (10 attacks) before any
test-day run (APR-021). A new version ships only if it keeps at least as many dev attacks and
removes at least as many dev false alarms as the version it replaces; otherwise the old version is
used. The rule was written before the 2.1.0 dev result was seen.

Baseline 2.0.0 (Qwen 2.5 7B): attacks kept 10/10, false alarms removed 2/30.

2.1.0 (added the Wednesday base rate, an attack likelihood and the coverage rule): attacks kept
7/10, false alarms removed 19/30. Rejected: telling the agent that most alerts are false made
it dismiss real attacks. 2.2.0 keeps the likelihood and the coverage rule, drops the base rate.

2.2.0 (2.0.0 plus the likelihood and the coverage rule, no base rate): attacks kept 5/10, false
alarms removed 13/30. Rejected. **2.0.0 ships** for every test-day run, both models. Finding: a
7B agent's dismiss/keep balance swings with one added sentence; only the fixed dev set caught it.
