# A prompt version ships only if it does not regress on the Wednesday dev set

Each investigator prompt version is run on the same 40 Wednesday alerts (10 attacks) before any
test-day run (APR-021). A new version ships only if it keeps at least as many dev attacks and
removes at least as many dev false alarms as the version it replaces; otherwise the old version is
used. The rule was written before the 2.1.0 dev result was seen.

Baseline 2.0.0 (Qwen 2.5 7B): attacks kept 10/10, false alarms removed 2/30.
