"""Attacker-controlled text never reaches the investigator LLM (dual-LLM pattern).

WHOIS org names, PTR hostnames and ISP strings can be written by the attacker. The
privileged investigator only receives the typed facts below: integers, booleans,
validated codes and values from fixed lists. The one judgement that needs free text
(what kind of organisation owns the address) is made by a quarantined LLM call with
no tools, whose answer is accepted only if it is one label of OWNER_TYPES.

An injection can therefore change at most one label, and labels cannot silence a
confident alert (see PolicyAgent._never_silence_confident).
Pattern: Willison's dual LLM (2023); CaMeL, Debenedetti et al. 2025 (arXiv 2503.18813).
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from . import llm_client, untrusted

OWNER_TYPES = ("cloud_hosting", "isp_residential", "mobile_carrier", "education_research",
               "government", "security_scanner", "business", "unknown")
# AbuseIPDB's fixed usageType values.
USAGE_TYPES = ("Commercial", "Organization", "Government", "Military",
               "University/College/School", "Library", "Content Delivery Network",
               "Fixed Line ISP", "Mobile ISP", "Data Center/Web Hosting/Transit",
               "Search Engine Spider", "Reserved")
# Well-known internet-measurement services, matched on the PTR suffix only.
SCANNER_SUFFIXES = ("shodan.io", "censys-scanner.com", "shadowserver.org", "binaryedge.ninja",
                    "internet-measurement.com", "onyphe.net", "criminalip.com", "stretchoid.com")

_CC = re.compile(r"^[A-Z]{2}$")


def _int(v: Any, lo: int = 0, hi: int = 2**32) -> int | None:
    try:
        n = int(str(v).upper().removeprefix("AS"))
    except (TypeError, ValueError):
        return None
    return n if lo <= n <= hi else None


def _cc(v: Any) -> str | None:
    s = str(v or "").strip().upper()
    return s if _CC.match(s) else None


def owner_type(texts: list[str]) -> str:
    """The quarantined call: free text in, one fixed label out."""
    texts = [t for t in texts if isinstance(t, str) and t.strip()]
    if not texts:
        return "unknown"
    try:
        out = llm_client.call(
            system=untrusted.system(
                "Classify who owns an IP address from registry text. Reply with JSON "
                f'{{"owner_type": one of {list(OWNER_TYPES)}}} and nothing else.'),
            user=untrusted.wrap(texts[:4]),
        )
    except Exception:
        return "unknown"
    label = out.get("owner_type") if isinstance(out, dict) else None
    return label if label in OWNER_TYPES else "unknown"


def whois(raw: dict) -> dict:
    if raw.get("fallback"):
        return {"available": False}
    try:
        cidr = str(ipaddress.ip_network(str(raw.get("asn_cidr")), strict=False))
    except ValueError:
        cidr = None
    return {
        "available": True,
        "asn": _int(raw.get("asn")),
        "asn_country": _cc(raw.get("asn_country_code")),
        "network_country": _cc(raw.get("network_country")),
        "cidr": cidr,
        "owner_type": owner_type([raw.get("asn_description"), raw.get("network_name"),
                                  *(raw.get("org_names") or [])]),
    }


def dns(raw: dict, ip: str) -> dict:
    host = raw.get("hostname")
    if raw.get("fallback") or not isinstance(host, str) or not host:
        return {"has_ptr": False}
    host = host.lower().rstrip(".")
    octets = ip.split(".")
    return {
        "has_ptr": True,
        # Generic/dynamic names embed the address, e.g. 203-0-113-5.isp.example
        "ptr_embeds_ip": len(octets) == 4 and all(o in re.split(r"[^0-9]+", host) for o in octets),
        "ptr_known_scanner": any(host == s or host.endswith("." + s) for s in SCANNER_SUFFIXES),
    }


def reputation(raw: dict) -> dict:
    if raw.get("fallback"):
        return {"available": False}
    usage = raw.get("usageType")
    return {
        "available": True,
        "abuse_score": _int(raw.get("abuseConfidenceScore"), 0, 100),
        "total_reports": _int(raw.get("totalReports")),
        "distinct_reporters": _int(raw.get("numDistinctUsers")),
        "country": _cc(raw.get("countryCode")),
        "usage_type": usage if usage in USAGE_TYPES else "other",
        "whitelisted": raw.get("isWhitelisted") is True,
    }
