# Case File 6: Breach Log

Case File 6 isn't a workstation or a branch office — it's Meridian's
own SIEM, the system meant to catch exactly the kind of intrusion this
engagement has been. It fails at its one job in the most Meridian way
possible: a DEBUG-level trace line, left on in production, logged a
plaintext password during a failed authentication retry.

The account that password belongs to has one more property worth
noticing once you're looking at it with domain eyes: it's
Kerberoastable. A real TGS request, a real extracted ticket hash, and
an offline crack later, Odalys has that service account's real
password — not a shortcut, not a simulated version of the attack, the
actual technique working against Meridian's actual domain.

It's the strongest account the engagement has found yet. It's also,
buried in the same SIEM nobody tuned correctly, the first real
evidence that GHOST-0 wasn't hypothetical: something else touched
this account, weeks before Odalys did.
