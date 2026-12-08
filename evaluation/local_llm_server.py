"""Serve a local GGUF model on an OpenAI-compatible endpoint (llama.cpp, CUDA).

Runs in its own venv (data/llm-venv) so the project's dependencies stay small:
    data/llm-venv/Scripts/python evaluation/local_llm_server.py
Then point the pipeline at it:
    LLM_BASE_URL=http://127.0.0.1:8000/v1  LLM_MODEL=qwen2.5-7b-instruct
"""
import glob
import os
import sys

# CUDA runtime/cuBLAS DLLs come from NVIDIA's pip wheels; Windows must be told where.
site = os.path.join(sys.prefix, "Lib", "site-packages", "nvidia")
for d in glob.glob(os.path.join(site, "*", "bin")):
    os.add_dll_directory(d)
    os.environ["PATH"] = d + os.pathsep + os.environ["PATH"]

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL = os.path.join(ROOT, "data", "models", "qwen2.5-7b-instruct-q4_k_m-00001-of-00002.gguf")

sys.argv = [sys.argv[0], "--model", MODEL, "--model_alias", "qwen2.5-7b-instruct",
            "--n_gpu_layers", "-1", "--n_ctx", "8192", "--host", "127.0.0.1", "--port", "8000",
            "--seed", "0"]
from llama_cpp.server.__main__ import main  # noqa: E402

main()
