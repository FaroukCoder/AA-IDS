# AA-IDS: Where the Project Stands

*Short summary for Professor Rubel, December 2026*

## What it is

An intrusion detection system that uses an AI agent only where it helps. Cheap rules and a small
machine-learning model watch all network traffic. Only the alerts they are unsure about go to an
AI agent, which investigates them with read-only tools and explains its verdict. Everything runs
locally on one ordinary gaming PC, with no cloud AI.

It grew out of my security project from last semester. That version put the AI on every alert:
it took about 40 seconds per alert and caught fewer attacks than three simple rules. So I rebuilt
it around one question: where does the agent actually help?

## How it works

- **Sentinel:** rules plus a small model check all traffic. Alerts it is sure about go straight
  to the analyst.
- **Agent:** a local AI model (Qwen) investigates only the uncertain alerts, with a hard limit of
  6 steps and 60 seconds per alert.
- **Safety rules in code, not in the prompt:** the agent can never silence an alert the sentinel
  is sure about, cannot dismiss an alert while evidence is missing, and anything that fails goes
  to a human.
- **Protection from prompt injection:** text an attacker can write (DNS names, WHOIS records) is
  never shown to the model that decides.

The design follows the PROMPTARCH principles, and every design decision is written down as a
short decision record. A fixed test set has to pass before any prompt change is used, and it has
already rejected two of my own changes.

## What I found so far

Tested on the public CIC-IDS2017 dataset: all settings were tuned on one day of traffic and tested
on other days. The agent is always compared with the same system without AI, showing the analyst
the same number of alerts.

- **The agent works well as a ranker.** When it decides which alerts the analyst sees first, the
  larger model (Qwen 4) put **22 real attacks** in front of the analyst, against **5** without AI.
- **It is not safe as a filter.** When it may hide alerts, it removes many false alarms but also
  hides about half of the real attacks.
- **It only knows what its tools tell it.** The smaller model dismissed every port scan because
  no tool told it why the alert was raised. The larger model caught 5 of 8.
- **Choosing which alerts to send is hard.** A selection rule learned on one day's attacks did not
  recognise new attack types on other days.
- **It is affordable:** 4 to 9 seconds per alert on one consumer GPU, twice as fast as last
  semester's version.

These results come from one dataset and still need confirming on a second one.

## What is built

A working system with a live web dashboard that shows each investigation step by step, the
evaluation code behind every number above, and about 650 automated tests.

## What the bachelor project could cover

- **Confirm the main result:** test on a second dataset and against live attacks in a small
  virtual lab, with real attack tools and normal background traffic.
- **Attack the agent:** plant prompt injections in DNS and WHOIS answers and test whether the
  code-level safety rules stop them where prompt-only defences fail.
- **Give the agent better evidence:** tools that explain why an alert was raised, and a smarter
  way to choose which alerts reach the agent.
- **Run it on small hardware:** check whether the cheap sentinel keeps up on a small, low-power
  device.

I would be glad to hear which of these you think fits a bachelor thesis best.
