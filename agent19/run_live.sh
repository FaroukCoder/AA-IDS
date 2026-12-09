#!/usr/bin/env bash
# ===== AISOC Agent #19 - LIVE demo (real model call) - macOS/Linux =====
cd "$(dirname "$0")" || exit 1
command -v python3 >/dev/null 2>&1 || { echo "[!] python3 not found"; exit 1; }
echo "[*] Installing live deps (pyyaml, openai, httpx[socks])..."
python3 -m pip install --quiet pyyaml openai "httpx[socks]" socksio 2>/dev/null || pip install --quiet pyyaml openai "httpx[socks]" socksio
echo
python3 live_demo.py "$@"
