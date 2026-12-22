"""Reconnaissance (active + passive): discover the live IPv6 segment before attacking.

Equivalent in spirit to THC-IPv6 ``alive6`` / ``dump_router6`` and SI6 ``scan6`` - point it
at a real interface and it tells you the routers, on-link prefixes, DNS servers and live
hosts, so the output feeds straight into the attack modules' ``--prefix`` / ``--target`` /
address options."""
