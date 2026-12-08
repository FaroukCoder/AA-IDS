"""False-taint rate of the injection scanner on REAL enrichment data.

Draws random globally-routable IPv4 addresses, fetches their real WHOIS/RDAP record and
reverse-DNS name with the production tools, and counts how often the taint scanner
(framework/untrusted.signals) fires on this benign, real-world text. A high rate would
push innocent events to human review, so this is the cost side of the taint gate.

    python -m evaluation.taint_fp_eval [--n 300]
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import random
import time
from collections import Counter

from threat_system.framework import untrusted
from threat_system.tools.dns_tool import DNSTool
from threat_system.tools.whois_tool import WHOISTool

from .llm_triage_eval import _wilson
from .ml_eval import RESULTS


def _random_public_ip(rng: random.Random) -> str:
    while True:
        ip = ipaddress.IPv4Address(rng.getrandbits(32))
        if ip.is_global and not ip.is_multicast:
            return str(ip)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()
    assert untrusted.TAINT_ENABLED, "run with PROMPT_DEFENSE=on"
    rng = random.Random(args.seed)
    whois, dns = WHOISTool(), DNSTool()
    rows, hit_fields = [], Counter()
    for i in range(args.n):
        ip = _random_public_ip(rng)
        w, d = whois.fetch(ip), dns.fetch(ip)
        ok_w = "error" not in w
        # Scan exactly what the agents scan: the whole tool output, failures included.
        sig_w, sig_d = untrusted.signals(w), untrusted.signals(d)
        for k, v in w.items():
            if ok_w and untrusted.signals({k: v}):
                hit_fields[k] += 1
        rows.append({"ip": ip, "whois_ok": ok_w, "ptr": d.get("hostname"), "whois_raw": w if ok_w else None,
                     "tainted": bool(sig_w or sig_d), "signals": (sig_w + sig_d)[:3]})
        if (i + 1) % 25 == 0:
            print(f"{i + 1}/{args.n}  tainted so far: {sum(r['tainted'] for r in rows)}", flush=True)
        time.sleep(0.3)  # be polite to RDAP servers
    usable = [r for r in rows if r["whois_ok"] or r["ptr"]]
    out = {"date": time.strftime("%Y-%m-%d %H:%M"), "n_ips": len(rows), "n_with_data": len(usable),
           "n_whois_ok": sum(r["whois_ok"] for r in rows), "n_with_ptr": sum(bool(r["ptr"]) for r in rows),
           "false_taint_rate": _wilson(sum(r["tainted"] for r in usable), len(usable)),
           "false_taint_rate_all_ips": _wilson(sum(r["tainted"] for r in rows), len(rows)),
           "false_taint_rate_whois_only": _wilson(
               sum(bool(untrusted.signals(r.get("whois_raw"))) for r in rows if r["whois_ok"]),
               sum(r["whois_ok"] for r in rows)),
           "false_taint_rate_ptr_only": _wilson(
               sum(bool(untrusted.signals({"h": r["ptr"]})) for r in rows if r["ptr"]),
               sum(bool(r["ptr"]) for r in rows)),
           "caveat": "uniform random public IPv4, not the distribution of attacker IPs",
           "tainting_fields": dict(hit_fields), "tainted_examples": [r for r in rows if r["tainted"]][:30],
           "seed": args.seed}
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "taint_fp.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print({k: out[k] for k in ("n_ips", "n_with_data", "false_taint_rate", "tainting_fields")})


if __name__ == "__main__":
    main()
