"""Run LLM experiments politely on a shared desktop GPU.

- One GPU job at a time: holds a byte-range lock on the machine-wide lock file
  (AA_IDS_GPU_LOCK, default E:/AI/gpu.lock), the same protocol as the owner's other
  GPU tools.
- Waits while Serato DJ or Ableton Live is open (a GPU crash would end a live set),
  checked before every alert, not only at the start.
- Unloads the Ollama model afterwards so it does not keep holding VRAM.
No-op lock on non-Windows machines.
"""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import time
import urllib.request

LOCK = os.environ.get("AA_IDS_GPU_LOCK", "E:/AI/gpu.lock")
MUSIC_APPS = ("Serato DJ Pro", "Serato DJ Lite", "Ableton Live")  # not ableton-mcp / AbletonAudioCpl


def music_apps_open() -> list[str]:
    if os.name != "nt":
        return []
    out = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True, text=True,
                         encoding="utf-8", errors="replace").stdout
    names = {line.split('","')[0].strip('"') for line in out.splitlines() if line.strip()}
    return sorted(n for n in names if n.startswith(MUSIC_APPS))


def wait_for_music_to_stop() -> None:
    told = False
    while apps := music_apps_open():
        if not told:
            print(f"paused: {', '.join(apps)} is open", flush=True)
            told = True
        time.sleep(60)
    if told:
        print("resumed", flush=True)


def unload(model: str, base_url: str = "http://127.0.0.1:11434") -> None:
    body = json.dumps({"model": model, "keep_alive": 0}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(f"{base_url}/api/generate", body,
                                                      {"Content-Type": "application/json"}), timeout=60)
    except OSError:
        pass  # not Ollama, or already unloaded


@contextlib.contextmanager
def gpu_job(model: str):
    wait_for_music_to_stop()
    if os.name != "nt":
        yield
        return
    import msvcrt
    open(LOCK, "ab").close()
    with open(LOCK, "r+b") as fh:
        told = False
        while True:
            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if not told:
                    print("waiting for the GPU lock", flush=True)
                    told = True
                time.sleep(2)
        try:
            yield
        finally:
            unload(model)
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
