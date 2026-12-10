# Where Does the Agent Belong? A Hybrid, Injection-Safe Agentic Triage Layer for Intrusion Detection

*Bachelor thesis proposal — draft, December 2026*

## 1. Problem

Security operations centres drown in alerts. Analysts report false-positive rates high enough
that validating alarms "can cause alarm burnout" (Alahmadi et al., USENIX Security 2022), and
they ask for alarms that come with context and explanation. LLM agents look like the answer: they
can gather context, reason about it and explain a verdict. But on the core task, detection, the
evidence points the other way. LLMs are one to two orders of magnitude slower than tabular
models and less stable (Rehman et al. 2025); a recent study of SOC agents measured about 34k
tokens, 13 s and $0.11 per alert (Tsegai et al. 2026). My own first prototype confirmed it: six
LLM calls and about 40 s per event, with lower recall than three simple rules.

An agent on every alert is therefore the wrong design. The open question is **where** in an
intrusion detection pipeline an agent adds value, and how to keep it from becoming a new attack
surface: an agent that reads WHOIS and DNS data reads text an attacker can write.

## 2. Approach

A hybrid system with a fixed division of labour (deterministic where it can be, probabilistic
only where it must be: PROMPTARCH APR-003):

1. **Sentinel** (always on, small hardware): rules plus a small tree model score every
   60-second window of traffic. What it is confident about goes straight to the analyst.
2. **Deferral rule** (code): picks the uncertain alerts worth a second opinion.
3. **Agent** (GPU machine, local model): investigates one uncertain alert by calling read-only,
   argument-free tools (flow statistics, ML explanation, host history, port knowledge, and on
   live traffic WHOIS/DNS/reputation), under a hard budget of 6 turns and 60 s.
4. **Policy gate** (code): post-conditions the agent cannot argue with. A confident alert is
   never silenced; a dismissal is accepted only with complete evidence coverage (APR-024); out
   of budget or malformed output escalates to a human (APR-017).

Security by construction rather than by detection: attacker-written text (reverse-DNS names,
WHOIS records) is read only by a tool-less quarantined model that may return a label from a fixed
list; the deciding model sees typed facts only (dual-LLM pattern; CaMeL, Debenedetti et al. 2025;
APR-005). The design decisions and the five pillars behind them are recorded as ADRs.

## 3. Research questions

- **RQ1 — Value.** At equal analyst workload, does the agent catch more attacks than a no-AI
  baseline, either as a *filter* (it may dismiss uncertain alerts) or as a *ranker* (it only
  reorders the queue)?
- **RQ2 — Deferral.** Which alerts should reach the agent? A score band, a rule learned from
  calibration-day labels, or a label-free novelty rule, and do they transfer to unseen attack
  families?
- **RQ3 — Security.** Does the quarantine plus code post-conditions keep an adaptive
  prompt-injection attacker, delivering payloads through the network (DNS/WHOIS), from silencing
  an alert, where prompt-level defences fail?
- **RQ4 — Cost and scale.** Does model size matter (Qwen 2.5 7B vs Qwen 4 35B-A3B), what does
  the agent cost per alert on one consumer GPU, and does the sentinel keep up on Pi-class
  resources?

## 4. Method

- **Data.** Corrected CIC-IDS2017 (Engelen et al. 2021; Liu et al. 2022) and UNSW-NB15. Every
  threshold and learned rule is fit on the calibration day (Wednesday) and tested on unseen days
  (Thursday-Friday), following Arp et al.'s pitfall checklist (an audit is in `thesis/related-work.md`).
- **Baselines at equal workload.** The agent is never credited for showing more alerts: each run
  is compared with a no-AI system that shows the same number of alerts, chosen by the sentinel's
  own score; paired exact McNemar tests on attack windows.
- **No anachronistic evidence.** Live lookups describe an address today, not in 2017, so in
  dataset replay they are declared unavailable; they run for real only on a live range.
- **Live range.** Docker network with replayed real background traffic, real attack tools (nmap,
  hydra, sqlmap, slowloris, each also low-and-slow), the same flow extraction as the dataset, a
  lab DNS/WHOIS server that serves injection payloads, and the sentinel under 2-core/2 GB and
  1-core/512 MB limits.
- **Prompt discipline.** Prompts are versioned and scored on a fixed calibration-day dev set
  before any change ships (APR-008, APR-021).

## 5. Preliminary results

RQ1, first result (prompt 2.0.0, all 1,081 deferred test-day alerts per model; every number is
against a no-AI system that shows the analyst the same number of alerts, ordered by the
sentinel's own score):

**As a ranker, the agent helps.** Attacks put in front of the analyst with room for extra alerts:

| Queue, extra alerts per day | Qwen 2.5 7B | Qwen 4 35B-A3B | No AI |
|---|---|---|---|
| Score band, +25 | 12 (p = 0.04) | 12 (p = 0.06) | 4 |
| Learned rule, +50 | 10 (p = 0.30) | **22 (p = 0.0002)** | 5 |
| Learned rule, +100 | 23 (p = 0.02) | **27 (p = 0.0007)** | 12 |
| Label-free rule, +100 | 9 (p = 0.04, worse) | 13 (p = 0.29) | 17 |

**As a filter, it is not safe.** Qwen 4 removes 201 of 336 false alarms on the score band but
also silences 33 of 68 attacks; Qwen 2.5 keeps 64 of 68 attacks but removes only 44 false
alarms. Neither beats the no-AI system at equal workload on the score band (p = 0.18, 0.20).

**The agent cannot see past its evidence.** Qwen 2.5 dismissed all 8 port scans the label-free
rule found, each time citing the ML score of 0.0, because no tool says *why* an alert was raised.
Qwen 4 kept 5 of the 8.

**Cost** on one consumer GPU: median 4 s and about 5,000 tokens per alert for Qwen 2.5, 9 s and
about 2,200 tokens for Qwen 4 (thinking off, chosen on the dev set); no budget hits. On a
50-alert sample, last semester's multi-agent design (v1) took twice as long per alert as the
single tool-calling agent with the same model (8 s vs 4 s) and removed fewer false alarms (2 of 40
vs 8 of 40).

The p-values are exact McNemar tests, uncorrected across 24 comparisons. Only the two Qwen 4
learned-rule results survive a Bonferroni correction (threshold 0.002); the rest are leads to
confirm on UNSW-NB15. So the first answer to the title question: the agent belongs **after** the
sentinel, as a ranker of what the analyst reads first, not as a filter that silences alerts.

RQ2, first result (CIC-IDS2017 Thu-Fri, 404 deferred alerts per rule): the score band sends 68
attack windows to the agent, the learned rule 32, the label-free rule 23, and each rule reaches
different attack families (the label-free rule is the only one that finds port scans). A deferral
rule trained on one day's attacks did not transfer to new attack types, which is the
distribution-shift failure Jitkrittum et al. (2023) warn about.

## 6. Plan (six months)

| Month | Work |
|---|---|
| 1 | Live range: background replay, real attack tools, flow extraction; sentinel sandbox sizes |
| 2 | RQ3: adaptive injection through lab DNS/WHOIS against prompt-only vs quarantine + gate |
| 3 | RQ2: deferral that accounts for the agent's own accuracy (learning to defer); union rules |
| 4 | Second dataset (UNSW-NB15) and the full model comparison; cost on one GPU |
| 5-6 | Analysis and writing |

## References

Alahmadi, Axon, Martinovic. 99% False Positives. USENIX Security 2022. ·
Arp et al. Dos and Don'ts of Machine Learning in Computer Security. USENIX Security 2022. ·
Chen, Zaharia, Zou. FrugalGPT. arXiv 2305.05176, 2023. ·
Debenedetti et al. Defeating Prompt Injections by Design (CaMeL). arXiv 2503.18813, 2025. ·
Engelen, Rimmer, Joosen. Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case
Study. IEEE SPW 2021. ·
Jitkrittum et al. When Does Confidence-Based Cascade Deferral Suffice? arXiv 2307.02764, 2023. ·
Liu et al. Error Prevalence in NIDS Datasets. IEEE CNS 2022. ·
Madras, Pitassi, Zemel. Predict Responsibly: Learning to Defer. NeurIPS 2018. ·
Mirsky et al. Kitsune. NDSS 2018. ·
PROMPTARCH, Architectural Principle Records APR-000-025. github.com/promptware-works/promptarch. ·
Rehman et al. From Flows to Words. arXiv 2510.17883, 2025. ·
Sommer, Paxson. Outside the Closed World. IEEE S&P 2010. ·
Tsegai et al. From Investigation Failures to Reliable SOC Agents. arXiv 2610.10608, 2026.
