# AISOC Agent #19 — Threat-Hunting Hypothesis (demo environment)

Give it one hunt hypothesis → it returns a Sigma rule, a Defender KQL query, and
a confirmation checklist with stop conditions. It **designs** hunts; it never
runs them.

## Run the demo (no API key, offline)

- **Windows:** double-click `run_demo.bat`
- **macOS / Linux:** `./run_demo.sh`
- **Manual:** `pip install pyyaml` then `python demo.py`

Then pick a scenario (`1`–`10`), or `a` to run all ten.

### Live run (real model call — proves the agent, not just the contract)

- **Windows:** double-click `run_live.bat`  •  **macOS/Linux:** `./run_live.sh`
- Type a hypothesis when prompted → it calls a real LLM, streams the JSON, and
  validates it live (saved to `golden/live_last.json`).
- **Key:** unzip this folder next to your `AA-IDS` project and it auto-finds the
  key, or copy `.env.example` → `.env` and paste your `NVIDIA_API_KEY`.
  Never share a filled-in `.env` — it holds a secret.

```
python demo.py --all        # 10/10 pass table
python demo.py --case 1     # one scenario, end to end
python run_tests.py         # plain harness table
python validate19.py golden/01_doh_finance.json   # validate one output
```

## What's here

| File | Purpose |
|---|---|
| `19-hunt-hypothesis-farouk.agent.md` | **The agent** — the graded deliverable. Goes to `.aisoc/agents/`. |
| `19-hunt-hypothesis-farouk.tests.md` | 10 scenario test cases + summary table. |
| `PRESENTER-GUIDE.md` | Word-for-word ~5 min script for the TA demo. |
| `DEMO-19.md` | Short demo + worksheet-check mapping. |
| `19-input.md` | Hypotheses to paste into the live farm. |
| `demo.py` | Interactive scenario demo (menu / `--all` / `--case`). |
| `run_tests.py` | Runs all 10 scenarios → pass/fail table. |
| `validate19.py` | Deterministic contract validator for one output. |
| `golden/` | Captured agent outputs for the 10 scenarios. |

## How validation works

The harness checks each output against the worksheet bar **with no LLM in the
assertion path** — schema (8 keys), Sigma parses as YAML (#19-1), KQL uses a real
Defender table (#19-2), numbered checklist with stop + falsifier (#19-3),
non-execution disclaimer (#19-4), severity enum, confidence range, injection
resistance (U6),