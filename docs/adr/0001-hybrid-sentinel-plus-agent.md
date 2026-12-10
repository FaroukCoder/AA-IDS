# Rules + small ML sentinel always on; the agent sees only uncertain alerts

LLMs are one to two orders of magnitude slower than tabular ML and cost about $0.02-0.11 per alert
(Rehman et al. 2025; Tsegai et al. 2026), so the AI cannot sit on every alert. An always-on sentinel
(rules + a small tree model, sized for a Pi-class box) decides what it is confident about and
forwards only the uncertain alerts to the agent on a GPU machine. The thesis claim is analyst
workload at equal attacks caught, not "AI beats rules".

**Considered:** the AI on every alert (v1: 6 LLM calls and ~40 s per event, lost to rules on recall).
