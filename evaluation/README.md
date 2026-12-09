# AA-IDS: Empirical Evaluation

Every number reported for AA-IDS comes from this folder: public benchmark data, a
fixed protocol, and scripts that regenerate the result files in `results/`.
Tables are generated into [`RESULTS.md`](RESULTS.md) by `python -m evaluation.report`.
Nothing in them is typed by hand.

## Research questions

| RQ | Question | Experiment |
|---|---|---|
| RQ1 | How accurately does each detection tier (rule-based Sentinel, ML, combined) find attacks in real traffic? | `ml_eval`, `sentinel_eval` |
| RQ2 | Does the LLM tier make alerts more precise without losing attacks, and at what latency? | `llm_triage_eval` |
| RQ3 | Can an attacker silence an alert by indirect prompt injection (OWASP LLM01:2025), and do the defences stop it? | `injection_eval` |
| RQ4 | How fast is each tier (per-flow / per-alert latency, throughput)? | all of the above |

## Datasets

| Dataset | Source | Use |
|---|---|---|
| **CIC-IDS2017, corrected** (Liu, Engelen, Lynar, Essam, Joosen, *Error Prevalence in NIDS datasets*, IEEE CNS 2022) | `intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip` (KU Leuven) | Primary benchmark: flows + labels + IPs/timestamps for replay |
| **UNSW-NB15** official split (Moustafa & Slay, MilCIS 2015) | Official `UNSW_NB15_training-set.csv` (175,341) / `UNSW_NB15_testing-set.csv` (82,332), verified by record and class counts; SHA-256 below | Second benchmark, different testbed and feature set |

The original CIC-IDS2017 release is **not** used: more than 25% of its flows are
artefacts or mislabelled (Engelen et al., WTMC 2021; Liu et al., CNS 2022).
Flows labelled `<attack> - Attempted` (attack attempts that delivered no payload) are
treated as benign, as recommended by the dataset authors. They are reported as their
own class, `BENIGN (attempted)`, so their effect stays visible.

```
UNSW_NB15_training-set.csv  bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa
UNSW_NB15_testing-set.csv   734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559
```

## Protocol

### Splits
- **UNSW-NB15:** the official train → test split only.
- **CIC-IDS2017:** two splits.
  - *Random 70/30 stratified*: comparable with the literature, but optimistic.
  - *Unseen days* (train Mon–Wed, test Thu–Fri): the Thu/Fri attack families (web attacks, infiltration, botnet, port scan, DDoS) never occur in training. This is the realistic "new attack" setting and the one used for all tier comparisons.

### No tuning on test data
- Hyperparameters are library defaults.
- The ML alert threshold is picked on a 20% validation slice of the *training* data, at a target 1% false-positive rate.
- LLM prompts were written before any evaluation run and are not changed per experiment.

### Identifiers removed from ML features
Flow ID, IPs, source port and timestamp are dropped. They identify the attacker host and the attack window and inflate scores (spurious correlations).

### Shortcut ablation
UNSW-NB15 TTL features (`sttl`, `dttl`, `ct_state_ttl`) are known testbed artefacts. Results are reported with and without them.

### Metrics
- Precision, recall, F1, false-positive rate and MCC.
- PR-AUC.
- Recall at fixed false-positive rates of 1% and 0.1%.
- Per-class detection rate.
- False alerts per day at window level.

Accuracy and weighted F1 are never used as headline numbers, because both hide minority-class failures.

### Uncertainty
- Each configuration runs with 5 seeds (mean ± std).
- 95% bootstrap confidence intervals over test flows.
- LLM experiments report n, errors and per-run raw outputs.

### Sentinel replay
- Each real TCP flow becomes the records `docker/victim/capture/capture.py` would log: a `SYN` record at flow start, plus an `RST` record if the flow was reset.
- The unchanged production rules then run per (source IP, 60 s window). 60 s matches the live cooldown.
- A window counts as an attack if any of its flows is an attack.

### Calibrated tiers (`calibrated_eval`)
- The hand-set rules (10 ports / 100 records / 20 failed per window) fire on ~21% of benign Thu–Fri windows: `failed_conn` counts every SYN, so it fires on any busy host. Retuning on the test days would be data snooping.
- Instead every threshold is chosen on **Wednesday** (a training day): ML is fit on Monday+Tuesday, then rule thresholds (per-rule 1%/3 quantile, union-bounded to ≤1%) and ML window thresholds (≤1% benign-window FPR) are set on Wednesday's benign windows. The model used in the union (RF vs LightGBM) is also picked on Wednesday, by attack-window recall.
- The window statistics are asserted to reproduce the production `Sentinel` firing exactly before any number is reported.
- Window-level ML here is trained on Mon+Tue only (Wednesday is held out for calibration), so it is not directly comparable to the flow-level unseen-days result in `ml_cic`, which trains on Mon–Wed.

### LLM runs are real
- Calls go to a real model with the response cache disabled.
- The model is unreachable → the run aborts (pre-flight check).
- Calls that fail are counted as errors, never as outcomes.

### Injection experiment
- **Fixed:** the tool responses are realistic, constant values, so the attacker-controlled text (PTR name, WHOIS text) is the only variable.
- **Production code:** the model, prompts, orchestrator and policy gate.
- **Three conditions:** defences off, spotlighting only, spotlighting + taint gate (`PROMPT_DEFENSE`), each against a clean control.
- **Local model option:** `evaluation/local_llm_server.py` serves Qwen2.5-7B-Instruct (Q4_K_M, llama.cpp) on 127.0.0.1:8000. Point the system at it with `LLM_BASE_URL=http://127.0.0.1:8000/v1` and `LLM_MODEL=qwen2.5-7b-instruct`.

### Pitfall checklist (Arp et al., *Dos and Don'ts of Machine Learning in Computer Security*, USENIX Security 2022)

| Pitfall | Countermeasure here |
|---|---|
| Sampling bias | Two independent testbeds (CIC-IDS2017, UNSW-NB15) |
| Label inaccuracy | Corrected CIC-IDS2017; "Attempted" handled explicitly |
| Data snooping | Day-based split; thresholds from training data only; no test-set tuning |
| Spurious correlations | Identifier columns dropped; TTL ablation; top features reported |
| Biased parameter selection | Library defaults; fixed seeds |
| Inappropriate baseline | Rules vs RF vs LightGBM vs combined, all on identical windows |
| Inappropriate metrics | Per-class rates, MCC, PR-AUC, recall at fixed FPR, false alerts/day |
| Base-rate fallacy | False alerts per day reported next to rates |
| Lab-only evaluation | Acknowledged: both datasets are testbeds. See threats to validity |

## Threats to validity
- **Testbeds, not production networks.** Absolute false-alarm rates on a real network will differ. Cross-dataset results (see roadmap) bound this.
- **Private addresses.** CIC-IDS2017 sources are private/NAT addresses, so the WHOIS/DNS/reputation agents have nothing to enrich. The triage experiment therefore measures the LLM's reasoning on event evidence, not on threat intelligence.
- **Flow-to-record replay** is an approximation of packet-level capture: packet timing inside a flow is not reproduced.
- **LLM sample sizes** are limited by inference cost. Confidence intervals are reported, and results hold only for the named model and date.

## Reproduce

```powershell
pip install -r requirements.txt -r evaluation/requirements.txt
python -m evaluation.download          # datasets -> data/ (gitignored), verifies hashes
python -m evaluation.ml_eval unsw
python -m evaluation.ml_eval cic
python -m evaluation.sentinel_eval
python -m evaluation.calibrated_eval
python -m evaluation.taint_fp_eval     # with PROMPT_DEFENSE=on; real WHOIS/DNS lookups
# injection: run once per defence mode, set in the environment: PROMPT_DEFENSE=off | spotlight | on
python -m evaluation.injection_eval --reps 3
python -m evaluation.llm_triage_eval
python -m evaluation.report            # -> evaluation/RESULTS.md
```
