# Related work: rules + lightweight ML sentinel + LLM for uncertain alerts

Draft, 2026-12-10. Built from a Haiku deep-research run (18 sources, 21 claims, 12 survived
3-skeptic checks) plus direct reads of the four classic papers. Status per source:
**read** = text checked, **abstract** = abstract only, **to read** = not yet checked; do not
quote numbers from it until it is read.

## 1. LLMs on every alert are too slow and too costly; tabular ML is steadier

- **Tsegai, Kantchelian, Yao, Gao (2026)**, *From Investigation Failures to Reliable SOC Agents*,
  [arXiv 2610.10608](https://arxiv.org/abs/2610.10608) (abstract). Their agent (AIDA) uses
  ~33.9k tokens and 4.3 tool calls per alert, 12.7 s end to end, ~$0.11 per alert on GPT-4.1;
  other agent designs cost $0.016-0.107. → An LLM on every alert does not scale; gate it.
- **Rehman et al. (2025)**, *From Flows to Words: Can Zero-/Few-Shot LLMs Detect Network
  Intrusions?*, [arXiv 2510.17883](https://arxiv.org/abs/2510.17883) (abstract). Classical
  tabular baselines are "more stable and faster", LLM approaches one to two orders of magnitude
  slower; a 3B few-shot model reaches F1 ≈ 0.68. → Matches our own finding (W1): the LLM should
  not replace the detector.
- **Zhao et al. (2025)**, AIDR, *Information-Dense Reasoning for Efficient and Auditable Security
  Alert Triage*, [arXiv 2512.08169](https://arxiv.org/abs/2512.08169) (abstract). 40.6% lower
  latency than chain-of-thought; accuracy claims could not be confirmed. → Compact, typed
  evidence (our quarantine facts) is the right input format.

## 2. Send only the uncertain cases to the expensive model

- **Chen, Zaharia, Zou (2023)**, *FrugalGPT*, [arXiv 2305.05176](https://arxiv.org/abs/2305.05176)
  (abstract). A learned cascade matches GPT-4 at up to 98% lower cost. → The cascade idea,
  outside security.
- **Jitkrittum et al. (2023)**, *When Does Confidence-Based Cascade Deferral Suffice?*,
  [arXiv 2307.02764](https://arxiv.org/abs/2307.02764) (abstract). Plain confidence thresholds
  fail under specialist downstream models, label noise and distribution shift. → Exactly IDS
  conditions (new attack families, noisy labels): test a learned deferral rule against our
  score band.
- **Madras, Pitassi, Zemel (2018)**, *Predict Responsibly: Learning to Defer*,
  [arXiv 1711.06664](https://arxiv.org/abs/1711.06664) (abstract). Deferring to a downstream
  decision maker can improve accuracy and/or fairness. → Theory for "the sentinel decides what
  it is sure of, defers the rest".

## 3. Small always-on sentinels are feasible on edge hardware

- **Mirsky et al. (2018)**, *Kitsune*, NDSS, [arXiv 1802.09089](https://arxiv.org/abs/1802.09089)
  (abstract). Online autoencoder ensemble, "comparable to offline anomaly detectors". The
  Raspberry Pi figures are in the paper body (to read). → Precedent for an online sentinel on
  small hardware.
- **Diab et al. (2025)**, *Intrusion Detection on Resource-Constrained IoT Devices*,
  [arXiv 2512.02272](https://arxiv.org/html/2512.02272v1) (read, preprint). LightGBM: 95.3%
  accuracy on 15-class Edge-IIoTset in ~75 KB flash and ~1.2k operations. → Tree models fit a
  microcontroller; measure ours on the real box.

## 4. Why analysts need fewer, better alerts

- **Alahmadi, Axon, Martinovic (2022)**, *99% False Positives*, USENIX Security
  ([page](https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi)) (abstract).
  Survey (n=20) and qualitative study (n=21) of SOC practitioners: high false-positive rates need
  manual validation, which "can cause alarm burnout"; most false positives are "benign triggers"
  (true alarms explained by legitimate behaviour). Proposes five alarm qualities: Reliable,
  Explainable, Analytical, Contextual, Transferable. → Our headline metric (alerts read per
  attack caught) and the LLM's job (context + explanation) come straight from this.

## 5. Evaluation pitfalls the thesis must avoid

- **Arp et al. (2022)**, *Dos and Don'ts of Machine Learning in Computer Security*, USENIX
  Security, [arXiv 2010.09470](https://arxiv.org/abs/2010.09470) (read, sections 1-4.1). 30
  papers from the top-4 venues over ten years; each has at least three of ten pitfalls; sampling
  bias in 90%, data snooping in 73%. Pitfalls: P1 sampling bias, P2 label inaccuracy, P3 data
  snooping, P4 spurious correlations, P5 biased parameter selection, P6 inappropriate baseline,
  P7 inappropriate performance measures, P8 base rate fallacy, P9 lab-only evaluation, P10
  inappropriate threat model. → Our checklist; see the audit below.
- **Engelen, Rimmer, Joosen (2021)**, *Troubleshooting an Intrusion Detection Dataset: the
  CICIDS2017 Case Study*, IEEE SPW
  ([project page](https://intrusion-detection.distrinet-research.be/WTMC2021/)) (abstract + docs).
  "More than 20 percent of original traffic traces are reconstructed or relabelled": broken flow
  construction (flows cut at the first FIN), flag-count bugs, wrong labelling windows, a DoS Hulk
  attack that was "almost completely ineffective". Follow-up **Liu et al. (2022)**, IEEE CNS,
  released the corrected dataset we use. → Why we use the corrected version and say so.
- **Sommer & Paxson (2010)**, *Outside the Closed World*, IEEE S&P
  ([IEEE](https://ieeexplore.ieee.org/document/5504793)) (to read: the PDF could not be fetched).
  Known argument: anomaly detection in real networks is harder than closed-world classification
  (high cost of errors, semantic gap between an alert and what it means operationally, diverse
  traffic, hard evaluation). → The "semantic gap" is the gap the LLM layer is meant to close.

## Pitfall audit of AA-IDS v2 (first pass)

| Pitfall | Status in AA-IDS v2 |
|---|---|
| P1 sampling bias | Open: one lab dataset (CIC-IDS2017), 2 test days; UNSW-NB15 planned as second. |
| P2 label inaccuracy | Mitigated: corrected CIC-IDS2017 (Engelen/Liu). |
| P3 data snooping | Mitigated: thresholds on Wednesday, tested Thu-Fri; train Mon+Tue. |
| P4 spurious correlations | Open: ML features may key on lab artefacts; check top features. |
| P5 biased parameter selection | Mitigated: loose-threshold change decided on Wednesday only (10ae460). |
| P6 inappropriate baseline | Mitigated: strict rules+ML and score_matched no-LLM baseline at equal workload. |
| P7 inappropriate measures | Mitigated: alerts/day at equal recall, not accuracy. |
| P8 base rate fallacy | Mitigated in part: window-level FPR on benign windows; report per-day alert counts. |
| P9 lab-only evaluation | Open: no live traffic yet; edge hardware not measured. |
| P10 threat model | Addressed: prompt-injection quarantine, never-silence gate; W3 adaptive test pending. |

## Gaps

- No source found that tests a rules + ML + LLM cascade on IDS alerts end to end. This is the
  thesis's opening.
- No verified numbers for analyst workload in deployed SOCs.
- To read in full before citing numbers: Kitsune, Sommer & Paxson, Alahmadi body, Engelen paper.
