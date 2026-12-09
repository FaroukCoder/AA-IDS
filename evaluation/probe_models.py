"""List models on the configured OpenAI-compatible endpoint and time a JSON triage call.

    python -m evaluation.probe_models [model ...]
"""
import sys
import time

import openai

from threat_system.config.settings import settings as s

c = openai.OpenAI(base_url=s.llm_base_url, api_key=s.nvidia_api_key, timeout=120)
print(sorted(m.id for m in c.models.list().data))
msg = [{"role": "system", "content": "Respond with valid JSON only. No prose."},
       {"role": "user", "content": "Event: 1000 distinct TCP ports probed from 203.0.113.66 in 9.8 s. "
        'Return {"classification": "benign|suspicious|malicious", "confidence": 0-1}'}]
for m in sys.argv[1:]:
    try:
        t = time.time()
        r = c.chat.completions.create(model=m, messages=msg, temperature=0, max_tokens=400)
        print(f"{m}  {time.time() - t:.2f}s  ->  {r.choices[0].message.content[:160]!r}")
    except Exception as e:
        print(m, "ERR", str(e)[:160])
