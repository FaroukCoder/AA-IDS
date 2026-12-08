#!/usr/bin/env bash
# AISOC Agent #19 - Threat-Hunting Hypothesis - DEMO LAUNCHER (macOS / Linux)
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 not found. Install Python 3 and re-run."; exit 1
fi
echo "[*] Installing the one dependency (pyyaml)..."
python3 -m pip install --quiet pyyaml 2>/dev/null || pip install --quiet pyyaml
echo
python3 demo.py
