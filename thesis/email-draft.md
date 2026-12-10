# Email draft to the professor

Send from your university address. Attach `proposal.pdf` (export of `thesis/proposal.md`).
Fill the [brackets]. Keep it this short: the proposal carries the detail.

---

**Subject:** Bachelor thesis supervision: agentic intrusion detection (follow-up to our conversation)

Dear Professor [Name],

When we spoke about my security project from last semester, you said you would be open to
supervising it as my bachelor thesis. I have since turned it into a concrete proposal, attached
(3 pages), and built a first working version to test the idea.

The question is where an LLM agent actually belongs in intrusion detection. Running it on every
alert is too slow and too expensive, so my design keeps cheap rules and a small ML model on all
traffic and sends only the uncertain alerts to a local agent, with its safety rules enforced in
code rather than in the prompt. I designed it with your PROMPTARCH principles: safety-critical
decisions in code (APR-003), attacker-written text treated as data behind a quarantine (APR-005),
coverage-honest verdicts (APR-024), and a fixed evaluation set that every prompt change has to
pass first (APR-021). That last gate already rejected two of my own prompt changes.

First results on the corrected CIC-IDS2017 dataset, at equal analyst workload:
- As a ranker on a small queue, the agent put 3 times as many attacks in front of the analyst
  as ordering by the ML score (12 vs 4).
- It fails where its tools hide the evidence: it dismissed every port scan a novelty detector
  found, because it only saw the ML score.
- A deferral rule learned on one day's attacks did not transfer to new attack types.

These are from a 7B model and still need confirming on a second dataset; the larger Qwen 4
runs are in progress. [Update these lines when the Qwen 4 results are in.]

Would you be willing to supervise this as my bachelor thesis? I would be glad to come by during
your office hours, or to adjust the scope to what you think fits.

Kind regards,
[Your name]
[Student number, programme]
