# A confident alert can never end as log_only, whatever the AI says

`PolicyAgent` applies a post-condition in code: if the detector score is at or above the policy's
`never_suppress_at_or_above` (0.8; unknown counts as confident), a log_only verdict becomes an
escalation. Protected IPs alert instead of being silenced (a spoofed protected IP used to hide an
attack). The old guarantee rested on a regex that missed every adaptive payload; this one holds by
construction and is tested against 20,000 hijacked verdicts. Coordinating rule (APR-023): never
loosened on model-capability grounds.
