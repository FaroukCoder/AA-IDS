# Local models only

The system runs on one desktop through Ollama: Qwen 4 35B-A3B as the main agent model and
Qwen 2.5 7B as the reference, so the thesis can show whether model size matters. No cloud keys,
no per-call cost, reproducible by anyone with a 12 GB GPU. Prompts carry a version and the model
they were validated against; swapping the model re-runs the eval set (APR-008).
