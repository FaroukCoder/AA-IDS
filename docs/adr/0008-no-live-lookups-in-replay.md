# No live lookups when replaying a recorded dataset

CIC-IDS2017 was captured in 2017. A WHOIS, DNS or reputation lookup run today describes who holds
an address in 2026, not who held it at capture time, so it is anachronistic evidence (a form of
Arp et al.'s data snooping, P3). In historical replay the investigator therefore does not offer
those tools; code declares them unavailable and lists them as non-blocking coverage gaps
(APR-017, APR-024). They run for real only on live traffic: the live range (ADR-0004).

**Consequence:** in the dataset experiment the agent judges from flow statistics, the ML
assessment, host history and port knowledge only.
