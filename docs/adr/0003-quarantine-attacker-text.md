# Dual-LLM quarantine: the deciding model gets typed facts only

WHOIS, DNS and reputation answers contain attacker-chosen text. A tool-less quarantined LLM reads
that text and may only return a label from a fixed list (owner type); code turns the rest into
typed fields (ASN, country, CIDR, booleans). The deciding model never sees the raw text (dual-LLM
pattern, Willison; CaMeL, Debenedetti et al. 2025). The regex detector stays only as a tripwire.

**Considered:** delimiting and a "treat as data" instruction alone. APR-005 forbids delimiting as
the only safeguard on a high-blast path, and the regex missed all four adaptive payloads.
