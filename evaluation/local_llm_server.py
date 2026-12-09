"""Serve a local GGUF model on a minimal OpenAI-compatible endpoint (llama.cpp, CUDA).

Runs in its own venv (data/llm-venv) so the project's dependencies stay small:
    data/llm-venv/Scripts/python evaluation/local_llm_server.py
Then point the pipeline at it:
    LLM_BASE_URL=http://127.0.0.1:8000/v1  LLM_MODEL=qwen2.5-7b-instruct

Only POST /v1/chat/completions (stream or not) and GET /v1/models. The bundled
llama_cpp.server (0.3.4) fails against current FastAPI/anyio, so this stays stdlib.
Requests are served one at a time (one GPU model); binds to loopback only.
"""
import glob
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

# CUDA runtime/cuBLAS DLLs come from NVIDIA's pip wheels; Windows must be told where.
site = os.path.join(sys.prefix, "Lib", "site-packages", "nvidia")
for d in glob.glob(os.path.join(site, "*", "bin")):
    os.add_dll_directory(d)
    os.environ["PATH"] = d + os.pathsep + os.environ["PATH"]

from llama_cpp import Llama  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL = os.path.join(ROOT, "data", "models", "qwen2.5-7b-instruct-q4_k_m-00001-of-00002.gguf")
ALIAS = "qwen2.5-7b-instruct"
MAX_BODY = 1 << 20

llm = Llama(model_path=MODEL, n_gpu_layers=-1, n_ctx=8192, seed=0, verbose=False)


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/") == "/v1/models":
            return self._json(200, {"object": "list", "data": [{"id": ALIAS, "object": "model", "owned_by": "local"}]})
        self._json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        if self.path.rstrip("/") != "/v1/chat/completions":
            return self._json(404, {"error": {"message": "not found"}})
        n = int(self.headers.get("Content-Length") or 0)
        if not 0 < n <= MAX_BODY:
            return self._json(413, {"error": {"message": "bad body size"}})
        try:
            req = json.loads(self.rfile.read(n))
            kw = {"messages": req["messages"], "temperature": float(req.get("temperature", 0)),
                  "max_tokens": int(req.get("max_tokens") or 1024), "seed": 0}
        except (ValueError, KeyError, TypeError) as e:
            return self._json(400, {"error": {"message": f"bad request: {e}"}})
        t0 = time.perf_counter()
        if not req.get("stream"):
            out = llm.create_chat_completion(**kw)
            out["model"] = ALIAS
            self._json(200, out)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            for chunk in llm.create_chat_completion(stream=True, **kw):
                chunk["model"] = ALIAS
                self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
            self.close_connection = True
        print(f"chat completion {time.perf_counter() - t0:.2f}s", flush=True)

    def log_message(self, *a):  # request lines are noise; timings are printed above
        pass


if __name__ == "__main__":
    print(f"serving {ALIAS} on http://127.0.0.1:8000/v1", flush=True)
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
