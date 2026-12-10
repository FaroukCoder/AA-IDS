# The agent is tested as filter and as ranker, under a fixed budget

As a filter the agent may silence uncertain alerts; as a ranker it only reorders the queue the
analyst reads (top N per day). Both are scored at equal analyst workload against the no-AI
ranking by ML score. Each alert gets at most 6 tool turns and 60 seconds, enforced in code; hitting
a limit escalates the alert to a human, never silences it (APR-011, APR-017).
