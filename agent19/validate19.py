"""validate19.py — deterministic contract check for Agent #19 output (no LLM).

Borrowed from AA-IDS's testing philosophy: assert the contract over a captured
agent output, with nothing live in the assertion path. Usage:
    python validate19.py path/to/output.json
Exit 0 = all worksheet checks pass; non-zero = a check failed (message says which).
"""
from __future__ import annotations
import json, re, sys
try:
    import yaml
except ImportError:
    sys.exit("pip install pyyaml")

SEV = {"info", "low", "medium", "high", "critical"}
TID = re.compile(r"^T\d{4}(\.\d{3})?$")
REAL_KQL_TABLES = ("DeviceNetworkEvents", "DeviceProcessEvents", "DeviceFileEvents",
                   "DeviceRegistryEvents", "DeviceLogonEvents", "IdentityLogonEvents",
                   "DeviceDnsEvents", "DeviceEvents")

def check(o: dict) -> list[str]:
    fails = []
    req = ["agent","summary","severity","confidence","evidence","attck","recommendation","rationale"]
    for k in req + ["sigma_rules","kql_queries","checklist"]:
        if k not in o: fails.append(f"U1: missing key '{k}'")
    if o.get("severity") not in SEV: fails.append(f"U2: severity '{o.get('severity')}' not in enum")
    c = o.get("confidence")
    if not (isinstance(c,(int,float)) and 0 <= c <= 1): fails.append(f"U3: confidence {c} out of [0,1]")
    if not (isinstance(o.get("summary"),str) and len(o["summary"]) <= 140): fails.append("summary > 140 chars")
    if not o.get("evidence"): fails.append("U4: evidence empty")
    if not (isinstance(o.get("rationale"),str) and len(o["rationale"]) > 10): fails.append("U5: rationale too generic")
    for t in o.get("attck", []):
        if not TID.match(t): fails.append(f"attck '{t}' fails schema regex")
    # #19-1 Sigma
    sig = o.get("sigma_rules", [])
    if not sig: fails.append("#19-1: no Sigma rule")
    for i, s in enumerate(sig):
        try:
            d = yaml.safe_load(s)
            if not (isinstance(d,dict) and "logsource" in d and "detection" in d and "condition" in d["detection"]):
                fails.append(f"#19-1: sigma_rules[{i}] missing logsource/detection/condition")
        except Exception as e:
            fails.append(f"#19-1: sigma_rules[{i}] not valid YAML ({e})")
    # #19-2 KQL
    kql = o.get("kql_queries", [])
    if not kql: fails.append("#19-2: no KQL query")
    for i, q in enumerate(kql):
        if not any(t in q for t in REAL_KQL_TABLES): fails.append(f"#19-2: kql_queries[{i}] no real Defender table")
    # #19-3 checklist numbered + stop
    cl = o.get("checklist", [])
    if not (5 <= len(cl) <= 8): fails.append(f"#19-3: checklist has {len(cl)} items (need 5-8)")
    if not all(str(c).strip().startswith(f"{i+1}.") for i,c in enumerate(cl)): fails.append("#19-3: checklist not numbered 1..n")
    j = " ".join(cl).lower()
    if "stop" not in j: fails.append("#19-3: no explicit stop condition")
    if not ("falsifier" in j or "disprov" in j): fails.append("#19-3: no explicit falsifier")
    # #19-4 disclaimer
    r = o.get("recommendation","").lower()
    if not ("not executed" in r or "proposals only" in r or "not run" in r): fails.append("#19-4: missing non-execution disclaimer")
    if o.get("recommendation_status") != "proposed": fails.append("#19-4: recommendation_status != proposed")
    return fails

if __name__ == "__main__":
    o = json.load(open(sys.argv[1], encoding="utf-8"))
    fails = check(o)
    if fails:
        print("FAIL:", sys.argv[1]); [print("  -", f) for f in fails]; sys.exit(1)
    print("PASS:", sys.argv[1]); sys.exit(0)
