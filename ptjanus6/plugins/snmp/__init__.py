"""SNMP / transition-MIB attacks (management plane).

The transition architectures expose their state through SNMP MIBs - the DS-Lite MIB
(RFC 7870, dsliteMIB = 1.3.6.1.2.1.240) on an AFTR and the NAT-MIB (RFC 4008
natSessionTable = 1.3.6.1.2.1.123.1.9) / NATV2-MIB (RFC 7659) on a CGN/translator. An
operator who leaves SNMP reachable with a guessable community hands an attacker the whole
subscriber map: every softwire endpoint and every active NAT binding, plus - if a write
community exists - a lever to tear that state down. These modules walk those MIBs and,
optionally, abuse SET."""
