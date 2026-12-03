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

`Profile::PostQuantumHybrid` (`profile:post-quantum-hybrid`) is the strict
profile for TLS 1.3 and QUIC clients and servers that require a hybrid key
exchange. It offers the three [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
groups in this order:

1. SecP384r1MLKEM1024 (category 5), preferred;
2. X25519MLKEM768 and SecP256r1MLKEM768 (category 3), kept for
   interoperability with peers that have not deployed the category-5 group.

CIRG recommends "the highest security level each application can support", so use
the profile as is where both ends can afford the larger key shares (about 1.7
KB each way for the category-5 group), and set the group list on both ends to
SecP384r1MLKEM1024 only where the peer set requires category 5. Leave
X25519MLKEM768 in the list while any peer you must talk to lacks the larger
group. The `Connection` and `QuicConnection` servers ask a client that
supports the category-5 group but sent another share to retry with it, so
there the fallback is used only when the peer does not offer the preferred
group; the fixed-capacity engine (`fixed::Connection`) takes the first usable
hybrid share.

What the profile enforces, each with a test (REQ-CFG-011):

- No classical-only or standalone ML-KEM group can be negotiated. A group list
  with any other entry is `error:invalid-config` in every engine constructor,
  and a peer that offers only such groups fails the handshake.
- Resumed sessions still run a fresh hybrid exchange.
- 0-RTT is refused at configuration time, because early-data keys precede that
  exchange.
- There is no TLS 1.2 fallback in this library.

`intent:harvest-now-decrypt-later` selects this profile, because after the
2026-11-30 module-lattice result this project chose not to rest long-lived
confidentiality on a lattice-only group; CIRG encourages "hybrids that combine
schemes based on different mathematical foundations". `intent:national-security-system` stays on `profile:cnsa-2`,
because CNSA 2.0 names ML-KEM-1024. A deployment that wants the hybrid instead
uses `profile:post-quantum-hybrid`; its category-5 group SecP384r1MLKEM1024 is
ML-KEM-1024 plus P-384, but that is a different profile, not CNSA 2.0
conformance by itself.

The other profiles are not strict. `profile:default` offers X25519 and the
NIST curves as fallbacks, and neither it nor `profile:post-quantum` offers
SecP384r1MLKEM1024. `profile:post-quantum` also accepts standalone ML-KEM-768,
and `profile:cnsa-2` uses standalone ML-KEM-1024. Signature algorithms are a separate choice:
the hybrid profile does not require post-quantum certificates, so read
`group` and the authentication in the `SessionReport` separately when
inventorying TLS deployments for migration.

## Advisories (2026-11-30 to 2026-12-02)

- **NSA press release, 2026-12-02**, ["NSA Advises Immediate Transition to
  Post-Quantum Cryptography to Protect National Security
  Systems"](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
  It says "NSS owners and operators must prioritize implementation of
  Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)", and tells
  organizations to "Inventory cryptographic dependencies". This library's part: the hybrid profile above prefers the
  category-5 group, `intent:national-security-system` selects `profile:cnsa-2`,
  and the `SessionReport` records the negotiated group and suite for
  inventory. Conformance to an algorithm suite is not a validation: neither
  IronSocketLayer nor IronCrypto is CMVP validated, and nothing here is NSA
  approved.
- **NSA Cybersecurity Advisory, "Immediate Actions to Push Toward
  Post-Quantum"** (2026-12-01), the companion advisory. It has not been read
  for this repository, so no requirement is attributed to it.
  <!-- TODO(advisory-csa): map its specific actions to profiles and intents once the owner supplies the PDF. -->
- **ONCD/NSA/CISA joint statement, 2026-12-02.** It assesses that "recent SI
  advances do not present an immediate and widespread threat to that
  cryptography", and calls on industry and the government "to expeditiously
  upgrade our digital infrastructure". The disclosure of "recent discoveries
  that impact the security of some cryptographic systems currently in use" is
  in NSA's press release, above, not in this statement. It adds no known obligation; the hybrid profile and
  algorithm-agile configuration are how this library supports the upgrade.
- **CISA alert, 2026-11-30**, ["Defending Against Malicious Use of Agentic
  Offensive Frameworks"](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks).
  It is operational and says nothing about cryptography, so it is not cited
  for any algorithm choice. Its measures that touch a TLS deployment are
  limiting internet-facing assets, least privilege, network segmentation, and
  offloading logs to a protected SIEM. For agent-to-agent endpoints this
  library's own advice, not CISA's, is to configure mutual authentication and
  authorize each peer's verified certificate identity only for its assigned
  service.

IronWall and IronFortress are consumers of this stack, not members of it. The
stack is IronCrypto, IronProof, IronEvidence, IronKeys, IronPKI,
IronPrivacyGuard and IronSocketLayer.

## Research results and expert assessments (2026-11-30)

**Lattice cryptanalysis, November 2026.** Anthropic's paper "Galactic
quasi-polynomial quantum algorithms for integral and module lattices",
formalized in Lean
([anthropics/formal-math at commit 487d55985d80f85f6b749248c513ec43eae38336, `lattices/`](https://github.com/anthropics/formal-math/tree/487d55985d80f85f6b749248c513ec43eae38336/lattices)),
gives quantum algorithms for random search Module-LWE that are
quasi-polynomial in the ring degree when the module rank is polylogarithmic.
The formalization proves its statements on ML-KEM-like schemes to hold from
ring degree 2^29 for key recovery and 2^30 for message recovery, and on
ML-DSA-like keys from 2^30 for recovery of s1; these are where the statements
are proved to hold, not lower bounds. FIPS 203 and 204 fix the degree at 256,
and the authors state that the algorithms are not practical for the parameter
sets of ML-KEM and ML-DSA. The Cryptography Incident Review Group's
["Initial Assessment of Anthropic's Findings on Lattice Cryptography"](https://cirg.org/statements/1/)
(2026-11-30;
[archived](https://web.archive.org/web/20261130231515/https://cirg.org/statements/1/))
finds the attack far short of compromising the current NIST standards. It
recommends continuing the transition, the highest security level each
application can support and agile designs, and encourages hybrids that
combine schemes based on different mathematical foundations. Neither source
shows an attack that reaches any parameter set in use. IronSocketLayer's
`profile:post-quantum-hybrid` offers only the RFC 10024 groups, each ML-KEM
with ECDHE: SecP384r1MLKEM1024 first, and X25519MLKEM768 and
SecP256r1MLKEM768 for interoperability; `profile:post-quantum` also accepts
standalone ML-KEM-768 and `profile:cnsa-2` uses standalone ML-KEM-1024, and
neither of those is a hybrid.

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
