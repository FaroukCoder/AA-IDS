# Decisions

Every design decision serves one or more pillars. A new decision names the pillars it serves and
the ADR it supersedes, if any; two ADRs that decide the same thing is a bug. Principles are cited
by ID from PROMPTARCH (APR-NNN, https://github.com/promptware-works/promptarch).

## Pillars

1. **Safety floor in code.** The AI may add scrutiny, never remove it from an alert the detectors
   are confident about. Every safety check is deterministic code with a test. (APR-003, APR-017)
2. **Attacker text is data.** Text an attacker can write never reaches the model that decides.
   (APR-005)
3. **AI only where it pays.** Cheap deterministic detection runs on everything; the AI sees only
   uncertain alerts, under a hard budget. (APR-003, APR-011)
4. **Honest evidence.** Every claim is measured; eval cases come before changes; thresholds are fit
   on calibration days only; negative results are reported. (APR-021, APR-024; Arp et al. 2022)
5. **Local and reproducible.** Runs on one desktop with local models; prompts and models are
   versioned, and a model swap re-runs the evals. (APR-008)

## Records

| ADR | Decision | Pillars |
|---|---|---|
| [0001](0001-hybrid-sentinel-plus-agent.md) | Rules + small ML sentinel always on; the agent sees only uncertain alerts | 3, 4 |
| [0002](0002-never-silence-confident-alerts.md) | A confident alert can never end as log_only, whatever the AI says | 1 |
| [0003](0003-quarantine-attacker-text.md) | Dual-LLM quarantine: the deciding model gets typed facts only | 2 |
| [0004](0004-numbers-from-public-datasets.md) | Accuracy numbers only from public datasets; the Docker range is for live, edge and injection tests | 4 |
| [0005](0005-learned-deferral.md) | A learned deferral rule picks which alerts go to the agent (first result: negative) | 3, 4 |
| [0006](0006-local-models.md) | Local models only (Qwen 4 main, Qwen 2.5 reference) | 5 |
| [0007](0007-agent-roles-and-budget.md) | The agent is tested as filter and as ranker, under a 6-turn / 60 s budget | 1, 3, 4 |
| [0008](0008-no-live-lookups-in-replay.md) | No live WHOIS/DNS/reputation lookups when replaying a 2017 dataset | 4 |
| [0009](0009-prompt-gate.md) | A prompt version ships only if it does not regress on the Wednesday dev set | 4 |
| [0010](0010-thinking-level-on-dev.md) | Qwen 4 thinking level picked on the dev set by a rule fixed in advance | 4 |
