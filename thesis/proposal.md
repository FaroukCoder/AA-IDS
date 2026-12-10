# Where Does the AI Agent Belong in Intrusion Detection?

*Bachelor thesis proposal, December 2026*

## 1. The problem

Security analysts receive far more alerts than they can check, and most of them are false alarms.
AI agents built on large language models (LLMs) look like a fix: they can gather context, reason
and explain. But they are slow and expensive, and on detection itself simple rules often do better.
My own project from last semester showed this: about 40 seconds and six LLM calls per alert, and it
caught fewer attacks than three simple rules.

So putting an agent on every alert is the wrong design. My thesis asks **where in the pipeline an
agent actually helps**, and how to stop it from becoming a new way in for attackers: an agent that
reads DNS and WHOIS data is reading text that an attacker can write.

## 2. The idea

A hybrid system where each part does what it is best at:

1. **Sentinel (always on, cheap):** rules plus a small machine-learning model check all traffic.
   Alerts it is sure about go straight to the analyst.
2. **Agent (only for uncertain alerts):** a local LLM investigates each uncertain alert using
   read-only tools, with a hard limit of 6 steps and 60 seconds.
3. **Safety rules in code:** the agent can never silence an alert the sentinel is confident about,
   cannot dismiss an alert with missing evidence, and anything that goes wrong goes to a human.
4. **Protection from prompt injection:** text an attacker controls is never shown to the model that
   decides; a separate, tool-less model turns it into simple labels first.

I built it following the PROMPTARCH principles: safety rules live in code with a test, not in the
prompt (APR-003); attacker text is treated as data (APR-005); a verdict says what evidence is
missing (APR-024); and every prompt change must first pass a fixed test set (APR-021). Each design
decision is written down as a short decision record.

## 3. Research questions

1. **Value:** for the same amount of analyst work, does the agent find more attacks than the
   system without AI? Tested in two roles: as a *filter* (it may hide alerts) and as a *ranker*
   (it only decides what the analyst reads first).
2. **Which alerts to send:** what is the best rule for choosing which alerts go to the agent, and
   does it still work on attack types it has never seen?
3. **Security:** can an attacker who plants instructions in DNS or WHOIS data trick the agent into
   silencing an alert?
4. **Cost:** does a bigger model help, and what does each alert cost on one ordinary GPU?

## 4. How I test it

- **Public data:** the corrected CIC-IDS2017 dataset, later also UNSW-NB15. All settings are tuned
  on one day of traffic and tested on other days the system has never seen.
- **Fair comparison:** the agent is always compared with the no-AI system showing the analyst
  exactly the same number of alerts, so it gets no credit for simply showing more.
- **Test range:** a small virtual network with real attack tools and a fake DNS/WHOIS server
  that serves prompt-injection attacks, to test question 3 safely.

## 5. First results

I ran both local models on all 1,081 uncertain alerts from the test days.

**As a ranker, the agent helps.** With room for 50 extra alerts a day, the larger model
(Qwen 4) put **22 attacks** in front of the analyst, against **5** without AI. With room for 100,
it was 27 against 12. These are the strongest results so far and hold up statistically.

**As a filter, it is not safe.** When allowed to hide alerts, the larger model removed 6 in 10
false alarms but also hid half of the real attacks; the smaller model hid few attacks but also
removed few false alarms. Neither did better than the system without AI.

**The agent only knows what its tools tell it.** The smaller model dismissed every port scan,
because its tools only showed a low risk score and never said why the alert was raised. The larger
model caught 5 of the 8.

**Choosing which alerts to send is hard.** A selection rule learned on one day's attacks did not
recognise new attack types on other days.

**Cost:** 4 to 9 seconds per alert on one consumer GPU. The new single-agent design is twice as
fast as last semester's version with the same model.

So the first answer is: **the agent belongs after the cheap detectors, deciding what the analyst
looks at first, not deciding what gets hidden.** Apart from the ranker result, these numbers still
need confirming on the second dataset.

## 6. Plan (six months)

| Month | Work |
|---|---|
| 1 | Build the test range: real attack tools, background traffic, the cheap sentinel on small hardware |
| 2 | Prompt-injection attacks through DNS/WHOIS (question 3) |
| 3 | Better rules for choosing which alerts reach the agent (question 2) |
| 4 | Second dataset (UNSW-NB15) and the full model comparison |
| 5-6 | Analysis and writing |

## References

Alahmadi, Axon, Martinovic. 99% False Positives. USENIX Security 2022. ·
Arp et al. Dos and Don'ts of Machine Learning in Computer Security. USENIX Security 2022. ·
Debenedetti et al. Defeating Prompt Injections by Design (CaMeL). 2025. ·
Engelen, Rimmer, Joosen. Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case
Study. IEEE SPW 2021. ·
Jitkrittum et al. When Does Confidence-Based Cascade Deferral Suffice? 2023. ·
Madras, Pitassi, Zemel. Predict Responsibly: Learning to Defer. NeurIPS 2018. ·
PROMPTARCH, Architectural Principle Records. github.com/promptware-works/promptarch. ·
Rehman et al. From Flows to Words. 2025. ·
Tsegai et al. From Investigation Failures to Reliable SOC Agents. 2026.
