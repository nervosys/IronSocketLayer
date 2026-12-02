# Security policy

## Reporting a vulnerability

Report privately, not as a public issue. Open a GitHub security advisory on
`nervosys/IronSocketLayer`, or contact the maintainers directly if you cannot.

Useful reports include the version or commit, what you observed, and the
smallest input that shows it. A failing test is the most useful form. If you
believe the finding is exploitable, say what you think an attacker gains: that
decides how fast it moves, and only you can supply it.

You do not need a working exploit. A convincing argument that a handshake
check is missing, a bound is wrong, a certificate is accepted that should not
be, or a security property is reported that does not hold is worth reporting
on its own.

A flaw in a cryptographic primitive belongs to IronCrypto: report it to
`nervosys/IronCrypto`. IronSocketLayer implements no primitive.

## Hybrid TLS deployments

Select `Profile::PostQuantumHybrid` on TLS 1.3 and QUIC clients and servers
that require a hybrid key exchange. The profile offers the three [RFC 10024
groups](https://www.rfc-editor.org/rfc/rfc10024.html) with
SecP384r1MLKEM1024 first. Resumed sessions still use a fresh hybrid exchange.
The profile disables 0-RTT because early-data keys precede that exchange.
Where the peer set requires category 5, set the group list on both ends to
SecP384r1MLKEM1024 only.

Check the negotiated group and authentication separately in the
`SessionReport` when inventorying TLS deployments for migration.
For National Security Systems subject to CNSA 2.0, use the separate
`intent:national-security-system` selector and account for validation
requirements in product selection. [NSA transition advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

For agent-to-agent endpoints, configure mutual authentication and authorize
each peer's verified certificate identity only for its assigned service.
Limit endpoint exposure, segment agent services, and forward connection
events to a separately protected monitoring system. [CISA defensive guidance](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)

## What this project can and cannot claim

**IronSocketLayer is not FIPS 140-3 validated and not DO-178C certified**, and
neither is IronCrypto. Session reports carry `"validated": false`, and that
does not change until a certificate exists. The library supports a FIPS mode
that uses only algorithms IronCrypto's module approves and reports service
indicators; that is a prerequisite for validation, not validation.
[docs/FIPS.md](docs/FIPS.md) and [docs/DO-178C.md](docs/DO-178C.md) describe
what exists and what does not.

**It has not been independently reviewed.** The evidence in
[docs/VERIFICATION-2026-10-05.md](docs/VERIFICATION-2026-10-05.md) is the
author's:
- requirements-based tests, traced in [docs/TRACEABILITY.md](docs/TRACEABILITY.md);
- interoperability with OpenSSL 3.5 and public servers;
- AddressSanitizer fuzzing of every peer-facing parser;
- branch coverage, with a recorded disposition for every uncovered branch;
- execution on an emulated Cortex-M4.

None of that substitutes for review by someone else.
[docs/READINESS.md](docs/READINESS.md) lists what remains open.

## Supported versions

Before 1.0, only the latest release receives fixes.
