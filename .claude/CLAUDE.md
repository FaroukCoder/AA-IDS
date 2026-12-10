# CLAUDE.md — Threat Detection System

## What this project is
Hybrid intrusion detection for a bachelor thesis. An always-on Sentinel (rules + a small ML
model) decides what it is confident about; only uncertain alerts go to an LLM investigator
that calls typed tools. A Policy Agent applies safety post-conditions in code. v1 (multi-agent
orchestrator) is still selectable: `ThreatPipeline(investigator="v1")`.

## Stack
Python 3.11 · local LLMs through Ollama's OpenAI-compatible API (Qwen 4 35B-A3B main,
Qwen 2.5 7B reference) · scikit-learn / LightGBM · rich · pytest

## Key rules
- No LLM calls outside framework/llm_client.py
- No agent imports from another agent
- Safety rules live in code with a test, never only in a prompt (APR-003): never-silence and
  coverage post-conditions in PolicyAgent, the per-alert budget in the investigator
- Attacker-written text never reaches the deciding model: typed facts via framework/quarantine.py
- A prompt change bumps PROMPT_VERSION and is scored on the Wednesday dev set first
  (`py -m evaluation.triage_eval run --split dev`), before any test-day run (APR-021)
- Thresholds and learned rules are fit on calibration data only; never tune on test days
- Every design decision gets an ADR in docs/adr/ naming the pillars it serves (README there)
- Cite PROMPTARCH principles by ID next to the rule they produced (`# APR-024: ...`)
- All secrets in config/.env — never hardcoded; local Ollama needs no key
- Every tool.fetch() must have a mock for tests
- Tool failure → fallback AgentReport(fallback=True) — never raise to caller
- GPU runs go through evaluation/gpu.py (shared E:/AI/gpu.lock, pauses for music apps and games)

## Directory
agents/       LLM actors (v2: investigator.py; v1: orchestrator + specialists)
skills/       .md domain guidelines for v1 (no Python)
tools/        raw data fetchers (no LLM, mockable)
prompts/      .txt templates with {placeholders} (v1)
framework/    base classes, pipeline, policy gate, quarantine, llm_client
config/       settings + policy + .env
evaluation/   (repo root) experiments on public datasets; results/ is committed
docs/adr/     (repo root) design pillars and decision records
thesis/       (repo root) related work and proposal drafts
logs/         runtime output + caches (gitignored — only .gitkeep committed)
demo.py       demo entry point — run as: py -m threat_system.demo

## Notes
- framework/display.py covers all terminal output
- conftest.py lives at repo root — standard pytest convention, do not move
- logs/ contains only .gitkeep in version control; runtime JSON files are gitignored
