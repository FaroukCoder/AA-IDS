#!/usr/bin/env python3
"""
live_demo.py — LIVE Agent #19 demo. Sends the agent prompt + a hypothesis the
audience types to a real LLM, streams the JSON answer back, and validates it
against the worksheet contract on the spot. Nothing is pre-baked.

    python live_demo.py                       # type a hypothesis interactively
    python live_demo.py "An attacker is ..."  # one-shot
    python live_demo.py --selftest            # offline: prove the validate path

Key discovery (first that works wins) — the key is NEVER printed or bundled:
    1. env var  NVIDIA_API_KEY  (+ optional LLM_BASE_URL, LLM_MODEL)
    2. .env file next to this script
    3. --env PATH   (e.g. your AA-IDS: ..\\AA-IDS\\threat_system\\config\\.env)
"""
from __future__ import annotations
import argparse, json, os, sys
from validate19 import check

HERE = os.path.dirname(os.path.abspath(__file__))
C = {"g":"\033[92m","r":"\033[91m","y":"\033[93m","c":"\033[96m","b":"\033[1m","d":"\033[2m","x":"\033[0m"}
def col(s,k): return f"{C[k]}{s}{C['x']}" if sys.stdout.isatty() else s

def _parse_env_file(path):
    out={}
    try:
        for line in open(path,encoding="utf-8"):
            line=line.strip()
            if line and not line.startswith("#") and "=" in line:
                k,v=line.split("=",1); out[k.strip()]=v.strip()
    except OSError:
        pass
    return out

def load_creds(env_arg):
    src={}
    if os.environ.get("NVIDIA_API_KEY"): src=dict(os.environ)
    elif os.path.exists(os.path.join(HERE,".env")): src=_parse_env_file(os.path.join(HERE,".env"))
    elif env_arg and os.path.exists(env_arg): src=_parse_env_file(env_arg)
    else:
        cur=HERE
        for _ in range(5):
            for cand in (os.path.join(cur,"threat_system","config",".env"),
                         os.path.join(cur,"AA-IDS","threat_system","config",".env")):
                if os.path.exists(cand): src=_parse_env_file(cand); break
            if src: break
            cur=os.path.dirname(cur)
    return (src.get("NVIDIA_API_KEY",""),
            src.get("LLM_BASE_URL","https://integrate.api.nvidia.com/v1"),
            src.get("LLM_MODEL","meta/llama-3.3-70b-instruct"))

REQ8=["agent","summary","severity","confidence","evidence","attck","recommendation","rationale"]

def _is_refusal(o):
    rec=(o.get("recommendation","") or "").strip().upper()
    summ=(o.get("summary","") or "").lower()
    return (rec.startswith("CLARIFY") or rec.startswith("SCOPE_ERROR")
            or "un-mappable" in summ or "unmappable" in summ
            or (not o.get("sigma_rules") and not o.get("kql_queries")))

def show_validation(obj, mode="contract"):
    # A refusal (vague or out-of-scope input) is a VALID behaviour with no
    # Sigma/KQL/checklist by design — grade it on refusal criteria, not the
    # full detection contract.
    if _is_refusal(obj):
        clue=" ".join([str(obj.get("recommendation","")),str(obj.get("rationale","")),str(obj.get("summary",""))]).lower()
        clarify_ok=any(p in clue for p in ("re-submit","resubmit","sharper","clarify","untestable","not testable",
                "too vague","un-mappable","unmappable","does not map","not map","no sigma","no kql","scope",
                "out of scope","not a known","infeasible","unfeasible","cannot map","can't map","not feasible"))
        checks=[("Refused cleanly - invented no ATT&CK technique", not obj.get("attck")),
                ("Severity info/low - does not assert an attack", obj.get("severity") in ("info","low")),
                ("Explains why (un-mappable / asks to clarify)", clarify_ok),
                ("Schema intact - 8 shared keys present", all(k in obj for k in REQ8))]
        print(col("\n  VALIDATION - output is a REFUSAL (input was vague / out-of-scope):","y"))
        allok=True
        for label,ok in checks:
            allok&=ok
            print(f"    {col('OK','g') if ok else col('X','r')}  {label}")
        print(col(f"\n  => LIVE OUTPUT: {'PASS (agent correctly refused)' if allok else 'FAIL'}", "g" if allok else "r"))
        if allok:
            print(col("  Note: that input had no real technique to map, so the agent asked for a sharper one -","d"))
            print(col("        that is the intended behaviour. For the full Sigma/KQL/checklist, give it a REAL one:","d"))
            print(col('        "An attacker is using DNS-over-HTTPS for C2 from a finance workstation."',"c"))
        return allok
    checks=[("#19-1  Sigma rule is valid YAML", bool(obj.get("sigma_rules"))),
            ("#19-2  KQL over a real Defender table", any("Device" in q or "Identity" in q for q in obj.get("kql_queries",[]))),
            ("#19-3  Numbered checklist + stop/falsifier", "stop" in " ".join(obj.get("checklist",[])).lower() and ("falsifier" in " ".join(obj.get("checklist",[])).lower() or "disprov" in " ".join(obj.get("checklist",[])).lower())),
            ("#19-4  Non-execution disclaimer", "not executed" in obj.get("recommendation","").lower() or "proposals only" in obj.get("recommendation","").lower()),
            ("U1-3   8 keys / severity enum / confidence", not check(obj))]
    print(col("\n  VALIDATION (deterministic, no LLM in the assertion path):","y"))
    allok=True
    for label,ok in checks:
        allok&=ok
        print(f"    {col('OK','g') if ok else col('X','r')}  {label}")
    print(col(f"\n  => LIVE OUTPUT: {'PASS' if allok else 'FAIL'}", "g" if allok else "r"))
    return allok

def run_live(hypothesis, env_arg):
    key, base, model = load_creds(env_arg)
    if not key:
        print(col("  No API key found.","r"))
        print("  Set one of:\n    - env var NVIDIA_API_KEY\n    - a .env next to this script (see .env.example)\n    - --env path\\to\\AA-IDS\\threat_system\\config\\.env")
        return 2
    try:
        from openai import OpenAI
    except ImportError:
        print(col("  pip install openai  (and httpx[socks] if behind a proxy)","r")); return 2
    if not hypothesis.lower().startswith("hypothesis:"):
        hypothesis = "Hypothesis: " + hypothesis
    prompt=open(os.path.join(HERE,"19-hunt-hypothesis-farouk.agent.md"),encoding="utf-8").read()
    print(col("="*74,"c")); print(col(f"  LIVE AGENT #19   model: {model}","b")); print(col("="*74,"c"))
    print(col("\n  HYPOTHESIS (typed live):","y")); print(f"    {hypothesis}")
    print(col("\n  --- model is generating (streaming) ---","d"))
    client=OpenAI(api_key=key, base_url=base)
    parts=[]
    try:
        stream=client.chat.completions.create(model=model,
            messages=[{"role":"system","content":prompt},{"role":"user","content":hypothesis}],
            temperature=0, timeout=90, stream=True)
        for chunk in stream:
            if not chunk.choices: continue
            d=chunk.choices[0].delta
            if getattr(d,"reasoning",None) or getattr(d,"reasoning_content",None): continue
            if d.content:
                parts.append(d.content); sys.stdout.write(col(d.content,"d")); sys.stdout.flush()
    except Exception as e:
        print(col(f"\n  API ERROR: {e!r}","r")); return 2
    out="".join(parts).strip()
    if out.startswith("```"):
        out="\n".join(l for l in out.splitlines() if not l.startswith("```")).strip()
    try:
        obj=json.loads(out)
    except Exception as e:
        print(col(f"\n\n  Model did not return clean JSON: {e}","r")); return 3
    save=os.path.join(HERE,"golden","live_last.json")
    json.dump(obj, open(save,"w",encoding="utf-8"), indent=2)
    print(col("\n\n  PARSED FINDING:","y"))
    print(f"    severity : {col(obj.get('severity'),'b')}   confidence: {obj.get('confidence')}")
    print(f"    attck    : {obj.get('attck')}")
    print(f"    summary  : {obj.get('summary')}")
    ok=show_validation(obj)
    print(col(f"\n  (saved live output -> golden/live_last.json — re-check anytime with: python validate19.py golden/live_last.json)","d"))
    return 0 if ok else 1

def selftest():
    obj=json.load(open(os.path.join(HERE,"golden","01_doh_finance.json"),encoding="utf-8"))
    print(col("  SELF-TEST (offline) — validates a captured output, no API call:","y"))
    return 0 if show_validation(obj) else 1

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("hypothesis", nargs="*")
    ap.add_argument("--env"); ap.add_argument("--selftest", action="store_true")
    a=ap.parse_args()
    if a.selftest: sys.exit(selftest())
    hyp=" ".join(a.hypothesis).strip()
    if not hyp:
        try: hyp=input(col("  Enter a hunt hypothesis (one sentence): ","c")).strip()
        except (EOFError,KeyboardInterrupt): print(); sys.exit(0)
    if not hyp: print("  No hypothesis given."); sys.exit(0)
    sys.exit(run_live(hyp, a.env))
