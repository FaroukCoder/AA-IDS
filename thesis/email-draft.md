# Email to Professor Rubel

Send from your university address. Attach `proposal.pdf` (in this folder).
Fill in your name and student number at the bottom.

---

**Subject:** Bachelor thesis supervision: AI agents in intrusion detection

Dear Professor Rubel,

When we spoke about my security project from last semester, you said you would be open to
supervising it as my bachelor thesis. I have now turned it into a proposal, which I have attached
(about two pages), and built a first working version.

The idea is simple: AI agents are too slow and expensive to check every network alert, so my
system lets cheap rules handle most of the traffic and sends only the uncertain alerts to a local
AI agent. The safety rules live in code rather than in the prompt, following your PROMPTARCH
principles.

The first results are promising: when the agent decides which alerts the analyst should look at
first, it puts more than four times as many real attacks in front of them (22 against 5). When it
is allowed to hide alerts, though, it also hides real attacks, so the thesis is about finding
where the agent actually helps.

Would you be willing to supervise this as my bachelor thesis? I would be happy to come by during
your office hours to talk it through.

Kind regards,
[Your name]
[Student number, programme]
