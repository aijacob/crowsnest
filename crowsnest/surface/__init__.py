"""Attack surface discovery and monitoring.

Answers three questions for a domain you own:

    what do we have exposed?   discover.py   public records only, nothing touched
    is any of it unsafe?       posture.py    DNS, email and certificate hygiene
                               ../engine.py  site checks, after ownership is proven
    what changed?              snapshot.py   compared with the last run

Recursion is finite by construction. Only names inside the domain are ever
queued, every name is handled once, and hosts, rounds and pages all have caps,
so a scan cannot wander off across the internet.
"""

from __future__ import annotations
