# Accuracy numbers only from public datasets

Detection and workload numbers come from the corrected CIC-IDS2017 (Engelen et al. 2021; Liu et al.
2022) and UNSW-NB15: real background traffic, researcher labels, comparable with other work. The
v1 Docker lab (one attacker, no benign traffic, attacks written to trip the rules, private IPs)
gives no numbers. It becomes a live range for what datasets cannot show: the pipeline on live
flows, the sentinel under CPU/RAM limits, and prompt injection delivered through the lab's own DNS
and WHOIS server.
