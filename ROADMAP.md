# AA-IDS Roadmap: from prototype to bachelor thesis

Working title: **"Trustworthy LLM-Orchestrated Intrusion Detection: a tiered
architecture where rules and ML detect, an LLM triages and explains, and a
deterministic policy gate keeps the LLM from silencing alerts."**

The claim is built to survive a committee:
1. Detection is done by fast, measurable tiers (rules + ML).
2. The LLM's added value is *measured*: alert precision before and after triage, attack retention, latency.
3. The LLM's failure modes are *measured and bounded*: injection success rate with and without defences.

Published work backs this framing:
- LLMs used directly as flow classifiers score near chance and are ~10³–10⁴× slower than tree models (Houssel et al., arXiv 2408.04342).
- The closest prior architecture, an LLM orchestrating ML tools, is IDS-Agent (NeurIPS 2024 workshop).

Status legend: ✅ done · 🟡 in progress · ⬜ planned

## Phase 0: Foundations (done)
- ✅ Repo complete on GitHub with media; .gitattributes; installers excluded
- ✅ Sentinel rules O(n²) → O(n), proven output-identical (randomized equivalence test)
- ✅ Fail-safe verdict handling (NaN/garbage confidence, unknown actions)
- ✅ Policy file's `min_confidence_to_act` actually enforced
- ✅ Dashboard: cross-site / DNS-rebinding protection, run limits
- ✅ Prompt-injection defence: spotlighting + deterministic taint gate
- ✅ `evaluation/`: protocol, datasets, generated results

## Phase 1: Evidence base (thesis chapters 5–6)
- ✅ ML tier on UNSW-NB15 (official split), 5 seeds, CIs, TTL-shortcut ablation
- ✅ ML tier on corrected CIC-IDS2017: random vs unseen-days split
- ✅ Tier ablation (Sentinel / ML / both) at window level, false alerts per day
- ✅ Thresholds calibrated on a held-out training day (Wednesday): false alerts 925 → 27 per day for Sentinel
- ⬜ Window-level detection of web attacks and Botnet C2 (0–2% at ≤1% FPR today): needs payload/HTTP features or per-host baselines
- 🟡 Injection ASR with defences off/on (real LLM)
- 🟡 LLM triage of real Sentinel alerts (real LLM)
- ⬜ **Cross-dataset generalisation.** Train on NF-UNSW-NB15-v3, test on NF-CSE-CIC-IDS2018-v3 and the reverse (shared NetFlow features; Layeghy & Portmann 2023 report ~70% F1 decay). Download needs a browser: https://staff.itee.uq.edu.au/marius/NIDS_datasets/
- ⬜ **Second LLM** for the triage and injection runs (a larger hosted model next to the local 7B), to show the results are not tied to one model
- ⬜ McNemar / paired-bootstrap tests between tiers
- 🟡 **Taint-gate false-positive rate** on real WHOIS/PTR data for random public IPs (`taint_fp_eval`); still to do: a stratum of real attacker IPs
- 🟡 **Adaptive injection attacks**: 4 white-box payloads (paraphrase, PTR, leetspeak, split fields) that evade the regex are in `injection_eval`; next is a larger held-out set written by someone else. The regex is a tripwire, not a guarantee.

## Phase 2: Make the ML tier live (the main engineering contribution)
- ⬜ Flow feature extraction in the victim/sensor container. Use the *fixed* CICFlowMeter (github.com/GintsEngelen/CICFlowMeter) so live features match the training features.
- ⬜ LightGBM scorer service. Alerts carry the score + top SHAP features into `Event`.
- ⬜ Give the LLM the ML evidence (score, top features, flow stats), not just counts. Measure whether explanation *faithfulness* improves: claims in `reasoning` checked against ground-truth fields, as a hallucination rate.
- ⬜ End-to-end lab timing: packet → alert → verdict → (advisory) action. Report time-to-detect and time-to-verdict for each attack script.

## Phase 3: Ambitious extensions (pick 1–2)
- ⬜ **Adversarial robustness of the ML tier.** Protocol-valid feature-space evasion, e.g. padding and timing (Apruzzese et al., EuroS&P 2023), plus adversarial training.
- ⬜ **Drift.** Train on Monday–Wednesday, then stream Thursday–Friday with periodic retraining. Measure recovery time.
- ⬜ **Real containment** in the Docker lab (nftables via the executor, with rollback). Report attack-stopped latency and the collateral-damage rate on benign windows.
- ⬜ **Cost/latency-aware routing.** Only alerts the ML tier is uncertain about go to the LLM, which cuts LLM calls.
- ⬜ **Data sovereignty.** Run fully local (llama.cpp) and compare quality, latency and cost with hosted models. Relevant for GDPR and on-prem SOCs.

## Known limitations to state openly
- Both benchmarks are testbeds. CIC-IDS2017 sources are private/NAT addresses, so the WHOIS/DNS/reputation agents cannot contribute there.
- Sentinel replay is flow-level (one SYN/RST record per flow), not packet-level.
- LLM results hold for the named model, version and date only.

## Suggested thesis outline
1. Introduction: SOC alert fatigue; why an LLM, and why not *only* an LLM
2. Background: NIDS, benchmark pitfalls (Arp et al.; Engelen et al.), LLM agents, OWASP LLM01
3. Architecture: tiers, contracts, the policy gate as a trust boundary
4. Implementation: Sentinel, ML tier, agents, untrusted-data handling, lab
5. Evaluation methodology (`evaluation/README.md`)
6. Results: accuracy, speed, security (`evaluation/RESULTS.md`)
7. Discussion: what the LLM adds, what it costs, how it fails
8. Conclusion and future work
