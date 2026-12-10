# Changelog
## AA-IDS — LLM-Orchestrated Network Threat Detection System

---

## [Unreleased] — thesis v2 (branch `thesis-v2`)

### Added
- v2 investigator: one local LLM (Ollama) calling typed, argument-free tools in a bounded loop
- Uncertainty routing: confident alerts skip the LLM; only uncertain alerts are investigated
- Never-silence post-condition in code (ADR-0002) and a coverage gate (APR-024): no dismissal
  with skipped or failed evidence
- Dual-LLM quarantine for attacker-written WHOIS/DNS/reputation text (ADR-0003)
- 60 s / 6-turn budget per alert, out of budget escalates (ADR-0007)
- RQ2 triage experiment: filter and ranker roles vs no-AI baselines at equal workload,
  score band vs learned vs label-free deferral (ADR-0005), Wednesday dev set
- Design pillars and decision records in `docs/adr/`; related work in `thesis/`
- `evaluation/`: empirical evaluation on public benchmarks (corrected CIC-IDS2017, UNSW-NB15),
  with a written protocol (Arp et al. pitfall checklist), 5 seeds, bootstrap CIs, generated tables
- LightGBM / Random Forest flow-level ML tier, with thresholds picked on validation data
- Real-LLM indirect prompt-injection benchmark (OWASP LLM01) with defence ablation
- LLM triage experiment on real Sentinel alerts
- Spotlighting + deterministic taint gate: a hijacked LLM can no longer silence an alert

### Fixed
- Sentinel rules O(n^2) -> O(n) (identical output, randomized equivalence test)
- Malformed LLM verdicts (non-numeric/NaN confidence, unknown action) now fail safe
- Policy files' `min_confidence_to_act` was ignored; now enforced
- Dashboard: Origin/Host checks (cross-site + DNS rebinding), JSON-only POST, body cap, run limit
- A unit test silently called the real WHOIS/AbuseIPDB APIs

---

## [1.0.0] — April 2026

### Added
- Sentinel detection layer with 3 rule-based detectors
  (port scan, traffic spike, failed connections)
- Multi-agent orchestrator with LLM-decided sequential dispatch
- Specialist agents: WHOIS, DNS, Reputation (AbuseIPDB), Port Intel
- Skills system: domain reasoning guidelines as .md files loaded at runtime
- Policy Agent compliance gate (ALLOW / DOWNGRADE / ESCALATE / BLOCK)
- Executor with advisory mode, action log, and rollback support
- LLM response caching (SHA256-keyed) for reproducible evaluation
- AbuseIPDB response caching to preserve API quota
- Docker environment: Python/Scapy attacker container vs Nginx/SSH victim container
- Scapy packet capture on victim eth0 → JSONL for Sentinel
- Browser dashboard with WebSocket real-time pipeline updates
- Disco Elysium-themed visual UI with video state machine
- Cinematic investigation monologue panel with typewriter effect and
  persistent display; burst-run accumulation with separator dividers
- Spoofed-IP attack tool: real Scapy packets with arbitrary src IP
- 3 quick single-rule attack scripts (port scan, SSH spray, HTTP flood)
- 94 unit tests covering all pipeline layers including injection and fuzzing
- Synthetic 60-event demo run (`main.py --evaluate`). A pipeline self-check only, NOT evidence: superseded by `evaluation/`
- AbuseIPDB top-50 demo (all-positive and circular with the reputation agent, so no precision or FPR can be computed; superseded by `evaluation/`)
