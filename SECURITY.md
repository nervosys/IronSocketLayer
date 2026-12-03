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
exchange but are not National Security Systems. It offers the three
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) groups in this
order:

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
schemes based on different mathematical foundations".

No named profile offers a lattice-only group. `profile:post-quantum` offers
X25519MLKEM768 and SecP256r1MLKEM768 only (standalone ML-KEM-768 was dropped
from it), and `profile:cnsa-2` uses ML-KEM-1024 only inside
SecP384r1MLKEM1024. The standalone ML-KEM groups remain implemented, for a
caller who configures them by hand; `isl recommend` never selects them, under
any intent or policy (`no_intent_reaches_a_lattice_alone_profile`).
Signature algorithms are a separate choice: the general-purpose profiles do
not require post-quantum certificates, so read `group` and the authentication
in the `SessionReport` separately when inventorying TLS deployments for
migration.

## The national-security profile

`Profile::Cnsa2` (`profile:cnsa-2`, selected by
`intent:national-security-system`) is hybrid and exclusive (REQ-CFG-012):

| | Allowed | Source of each component |
|---|---|---|
| Key exchange | SecP384r1MLKEM1024 only (RFC 10024) | ML-KEM-1024: CNSA 2.0 (the CSA's Table I); P-384 ECDH: CNSA 1.0 (Table II) |
| Cipher suite | TLS_AES_256_GCM_SHA384 only | AES-256 and SHA-384: both tables |
| Signatures, handshake and certificates | ECDSA P-384 with SHA-384 only | CNSA 1.0 (Table II) |

- **Never a lattice algorithm alone.** ML-KEM-1024 is used only inside the
  hybrid, and ML-DSA-87 alone is not accepted, in the handshake or on any
  certificate. Through 0.8.0 this profile used ML-KEM-1024 and ML-DSA-87 alone;
  the owner's decisions of 2026-12-03 (D1, D3) replaced that. The id did not
  change, so a deployment that named `profile:cnsa-2` now gets the hybrid, and
  needs P-384 certificates in place of ML-DSA-87 ones.
- **Exclusive.** A configuration under the profile may narrow it but not add
  to it: any other suite, group or scheme, appended or substituted, is
  `error:invalid-config` at a client and a server, and so is ECH, whose HPKE
  uses X25519. The client offers only the profile; a peer that offers only
  something outside it (ML-KEM-1024 alone, P-384 alone, AES-128, an ML-DSA-87
  chain) is refused; every certificate a peer presents, and the trust anchor
  its path ends at, must carry a P-384 key, by IronPKI's CNSA policy
  (`x509::verify_cnsa_chain` and `x509::check_cnsa_keys`). Early data and authentication by an external PSK alone are refused
  (REQ-CFG-007). The FIPS gate is on.
- **The composite, when it exists.** Authentication is classical (CNSA 1.0)
  until a composite ML-DSA-87 + ECDSA-P384 signature
  (draft-ietf-lamps-pq-composite-sigs, MLDSA87-ECDSA-P384-SHA512) is in
  IronCrypto and has a TLS code point. Then it is added, first, to
  `Profile::Cnsa2.schemes()`, its key to IronPKI's `x509::check_cnsa_keys`,
  and its scheme to the allow-list in `tests/cnsa_exclusive.rs`; until then
  the reports say that authentication is not post-quantum.
- **Tests.** `tests/cnsa_exclusive.rs` enumerates the profile in the library
  and the ontology, every implemented suite, group and scheme a
  configuration could add, the client's ClientHello, and handshakes against
  peers outside the profile, and fails on anything not on its allow-list.
- **What it is not.** It is a stricter local policy built from CNSA 2.0 and
  CNSA 1.0 algorithms, not CNSA 2.0 conformance by itself, and nothing here
  is CMVP validated or NSA approved. A client still sends a GREASE
  `encrypted_client_hello` (random bytes naming HPKE suite 0x0001/0x0001), as
  every profile does so that ECH users do not stand out; it negotiates
  nothing, but a passive detector that reads ECH suite identifiers will see
  it.

## The default profile is CNSA first, post-quantum fallback

`profile:default` follows the NSA's CNSA 2.0 recommendations without being the
exclusive national-security profile (owner decision D5, 2026-12-03). It offers
SecP384r1MLKEM1024 first and X25519MLKEM768 second, and TLS_AES_256_GCM_SHA384
first, then ChaCha20-Poly1305. It offers no AES-128, and a server under it
offers no classical-only group, so a client that offers only those is refused.
A client appends P-384, X25519 and P-256 after the hybrids as a last resort
(owner amendment D5a), so it still reaches a server that offers no
post-quantum hybrid; that session is reported as not quantum-safe
(`quantumSafe: false`) with a recommendation. TLS 1.2 is not implemented, so
there is no TLS 1.2 last resort. Our own keys default to
ECDSA P-384. It still verifies classical peer signatures (ECDSA P-256,
Ed25519, RSA), because the public web PKI is classical and signatures are not
open to harvest-now-decrypt-later; each one accepted, and each session that
landed on X25519MLKEM768 instead of the CNSA hybrid, is reported in the
`SessionReport` under `cnsaDiagnostic`, with the reason and a recommendation.
`profile:compat` is the explicit opt-back to the pre-D5 default (classical
groups and AES-128 kept), a downgrade. A National Security System uses
`profile:cnsa-2`, which accepts nothing outside CNSA 2.0 plus the P-384
halves, as the CSA's action 5 asks. None of this is a validation: IronCrypto
is not CMVP validated.

## Government advisories and research (2026-11-30 to 2026-12-02)

What each source asks, and what this repository does about it. The
language is "maps to" or "implements the recommendations of": these are
advisories, not certification schemes, nobody has assessed IronSocketLayer
against them, and neither IronSocketLayer nor IronCrypto is CMVP validated.
Quotations are only from the verified texts.

### The sources

1. **NSA press release**, National Security Agency, 2026-12-02, "NSA Advises
   Immediate Transition to Post-Quantum Cryptography to Protect National
   Security Systems",
   <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>.
2. **Joint statement, NSA copy**, Office of the National Cyber Director, NSA
   and CISA, 2026-12-02, "Joint Statement from ONCD, NSA, and CISA on Recent
   Advances in Cryptographic and Cybersecurity Capabilities",
   <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/>.
3. **Joint statement, CISA copy**, ONCD, NSA and CISA, released 2026-12-02,
   "Joint Statement on Recent Advances in Cryptographic and Cybersecurity
   Capabilities", subtitled "Importance of Coordination Across Industries to
   Protect our Digital Infrastructure and the American People",
   <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>.
   The same statement as source 2; it cites Executive Order 14412,
   "Securing the Nation Against Advanced Cryptographic Attacks".
4. **NSA Cybersecurity Advisory PP-26-4956**, NSA, December 2026 (Ver 1.0),
   "Immediate Actions to Push Toward Post-Quantum",
   <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
   (PDF SHA-256
   `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`, as
   supplied by the owner on 2026-12-03, the site refusing automated download).
5. **CISA alert**, Cybersecurity and Infrastructure Security Agency,
   2026-11-30, "Defending Against Malicious Use of Agentic Offensive
   Frameworks",
   <https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks>.
6. **CISA guide**, CISA with the U.S. Army and federal partners, 2026-12-02,
   "Defense Critical Infrastructure Community Coordination Guide",
   <https://www.cisa.gov/resources-tools/resources/defense-critical-infrastructure-community-coordination-guide>.
7. **Anthropic, formal-math `lattices/`**, Anthropic, November 2026, the
   README (<https://github.com/anthropics/formal-math/blob/main/lattices/README.md>)
   and its four papers, with Lean 4 formalizations; the formalization of
   paper 1 was read at commit
   [487d559](https://github.com/anthropics/formal-math/tree/487d55985d80f85f6b749248c513ec43eae38336/lattices):
   1. "Galactic quasi-polynomial quantum algorithms for integral and module
      lattices",
      [`lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf`](https://github.com/anthropics/formal-math/blob/main/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf);
   2. "Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE
      and GapSVP",
      [`lattices/papers/02-search-svp-to-sis-and-lwe.pdf`](https://github.com/anthropics/formal-math/blob/main/lattices/papers/02-search-svp-to-sis-and-lwe.pdf);
   3. "A converse of the dual attack, and a quantum equivalence of SIVP and
      LWE at small noise rates",
      [`lattices/papers/03-converse-of-the-dual-attack.pdf`](https://github.com/anthropics/formal-math/blob/main/lattices/papers/03-converse-of-the-dual-attack.pdf);
   4. "Public-key encryption from GapSVP within Õ(n), classically: an
      adaptive reduction to decision LWE in dimension kn with exponential
      modulus",
      [`lattices/papers/04-pke-from-gapsvp-classical.pdf`](https://github.com/anthropics/formal-math/blob/main/lattices/papers/04-pke-from-gapsvp-classical.pdf).
8. **CIRG assessment**, Cryptography Incident Review Group, 2026-11-30,
   "Initial Assessment of Anthropic's Findings on Lattice Cryptography",
   <https://cirg.org/statements/1/>
   ([archived](https://web.archive.org/web/20261130231515/https://cirg.org/statements/1/)).

### NSA CSA PP-26-4956: the six actions

The CSA's own disclaimer: reference to any product "does not constitute or
imply its endorsement, recommendation, or favoring by the United States
Government, and this guidance shall not be used for advertising or product
endorsement purposes." Nothing below is an endorsement or a claim of one.

| CSA action | What IronSocketLayer does | What remains the operator's |
|---|---|---|
| 1. "Inventory where cryptography is currently used" | `isl inventory --json` (MCP `crypto_inventory`) lists every suite, group and signature scheme this build can negotiate, with its FIPS and post-quantum standing, where it stands against the CSA's Tables I and II, whether it is a lattice algorithm alone, the IronCrypto primitives beneath it and the profiles that offer it, plus the cryptography used outside negotiation (ECH, session tickets, SPKI pins). Every `SessionReport` records the negotiated group, suite, signature scheme and peer key. | The inventory describes the library, not a system: enumerating systems, recording "make/model/patch level, owners", and flagging long-lived data. |
| 2. "Move TLS services to TLS 1.3 with approved crypto profiles" | TLS 1.3 only; no TLS 1.2 fallback. "If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications": every hybrid here is RFC 10024's, and `profile:cnsa-2` is SecP384r1MLKEM1024 with AES-256 and ECDSA P-384 and nothing else, so no "weaker elliptic-curve" option is in it. | Choosing `profile:cnsa-2` for NSS endpoints, removing weaker options from every other TLS stack, and "Validating the resulting server configuration and documenting the change"; `isl check-config` and `isl probe` help with the validating. |
| 3. "Stand up PQC Certificate Authorities and roots of trust" | Nothing here issues roots; certificates are IronPKI's. Under `profile:cnsa-2` every certificate a peer presents and the anchor its path ends at must carry a P-384 key (IronPKI's `x509::verify_cnsa_chain`), within the base sizes the CSA names for roots (RSA 3072 or P-384). | Standing up the CA and roots (IronPKI, IronKeys, or a provider). |
| 4. "Replace or reconfigure certificates, PKI, and code signing" | Verification refuses what the profile does not list; ML-DSA-87 alone is refused under `profile:cnsa-2` until the composite exists. Certificate expiry is reported (`event:peer-certificate-expiring`). | Reissuing certificates and re-signing software; code signing is IronKeys' and IronPKI's. |
| 5. "Update and upgrade software and firmware to enable PQC": "configure the product to exclusively use the approved cryptography profile. Do not leave non-PQC defaults in place." | `profile:cnsa-2` is exclusive (REQ-CFG-012, `tests/cnsa_exclusive.rs`): a configuration cannot add to it, and `for_intent` never falls back from it. The general-purpose default leads with a hybrid but keeps classical fallback for interoperability, and is documented as not for NSS. | Upgrading, then configuring NSS deployments with `profile:cnsa-2` (or `intent:national-security-system`) rather than `profile:default`. |
| 6. "Triage non-upgradable systems and add live detection for residual weak cryptography" | `isl probe <host>...` (batch) and the MCP `tls_probe` tool attach a `cnsa` assessment to each endpoint: the negotiated suite, group, signature scheme and peer key, each flagged against Tables I and II and against `profile:cnsa-2`, with a verdict (`national-security-profile`, `cnsa-listed`, `weak`, `no-session`) and findings, as JSON. This is active and sees one endpoint's choice from this probe's offer. A passive observer of ServerHello and HelloRetryRequest over a capture is designed but not built (see below). `profile:cnsa-1` serves the CSA's interim, "update to use CNSA 1.0 algorithms". | Isolating non-upgradable systems, mitigation plans, and deploying passive live-traffic detection. |

**Passive detection (designed, not built).** In TLS 1.3 the ServerHello and
any HelloRetryRequest are sent in the clear and name the selected suite and
group; certificates and signature schemes are encrypted. A passive observer
would read TCP payloads from a capture (pcap) or a span port, reassemble the
first records of each direction, decode ClientHello, ServerHello and
HelloRetryRequest with this crate's own decoders (`msgs::ClientHello`,
`msgs::ServerHello`, which already refuse malformed input without panicking
and are fuzzed), and emit one JSON record per connection with the offered and
selected suite and group, each through the same `cnsa` assessment as
`isl probe`, signature fields marked unobservable. The capture reader is the
missing piece: it needs a pcap parser written here (no third-party crates),
bounds on reassembly memory, and QUIC Initial decryption (keys derive from
the connection ID, RFC 9001 section 5.2, which this crate implements) to see
QUIC handshakes. Its natural consumer is IronSecurity's weak-crypto rules.

### The NSA press release (source 1)

It says "NSS owners and operators must prioritize implementation of
Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)", and tells
organizations to "Inventory cryptographic dependencies, including public-key
algorithms, digital signatures, and firmware validation mechanisms" and to
"Ensure systems support cryptographic agility". This repository maps to
those as follows: `intent:national-security-system` selects the hybrid
`profile:cnsa-2`, built from CNSA 2.0 and CNSA 1.0 algorithms; `isl
inventory` and `SessionReport` are the inventory inputs; every profile is a
named, replaceable parameter set (agility), though a disabled IronCrypto
assumption is consulted only under the FIPS gate today, not yet in the
other profiles. Its
"prioritize appropriately validated products" is not met: nothing here is
CMVP validated. Firmware signatures and fielded equipment are not this
library's.

### The joint statement (sources 2 and 3)

Both copies carry the same statement. It assesses that "recent SI advances do
not present an immediate and widespread threat to that cryptography", and
calls on industry and the government "to expeditiously upgrade our digital
infrastructure". The disclosure of "recent discoveries that impact the
security of some cryptographic systems currently in use" is in NSA's press
release, not in this statement. It asks nothing specific of a library; the
hybrid profiles and algorithm-agile configuration are how this library
supports the upgrade.

### The CISA alert (source 5)

It is operational and says nothing about cryptography, so it is not cited for
any algorithm choice. Its measures that touch a TLS deployment are limiting
internet-facing assets, least privilege, network segmentation, and offloading
logs to a protected SIEM; they are the operator's. What this repository
supplies toward them: the MCP `tls_probe` tool refuses internal addresses
unless `ISL_MCP_ALLOW_PRIVATE=1`, and session reports are JSON an operator can
ship to a SIEM. For agent-to-agent endpoints this library's own advice, not
CISA's, is to configure mutual authentication and authorize each peer's
verified certificate identity only for its assigned service.

### The coordination guide (source 6)

It covers steady-state coordination between military installations and the
utilities, commercial partners and local governments that supply their
infrastructure. It has no cryptography content and asks nothing of a library.
It is organisational and the operator's; at most, `isl inventory` and probe
results are inputs to its dependency mapping and exercises.

### The lattice papers and CIRG (sources 7 and 8)

Paper 1 gives quantum algorithms for random search Module-LWE that are
quasi-polynomial in the ring degree when the module rank is polylogarithmic.
The formalization proves its statements on ML-KEM-like schemes to hold from
ring degree 2^29 for key recovery and 2^30 for message recovery, and on
ML-DSA-like keys from 2^30 for recovery of s1; these are where the statements
are proved to hold, not lower bounds. FIPS 203 and 204 fix the degree at 256.
Papers 2 to 4 are reductions among lattice problems (search SVP to SIS, SIVP,
LWE and GapSVP; a converse of the dual attack; public-key encryption from
GapSVP), not attacks on a parameter set. The README says: "The results are
asymptotic, and the algorithms are not practical for the parameter sets of
ML-KEM and ML-DSA." CIRG finds the attack far short of compromising the
current NIST standards. It recommends continuing the transition, the highest
security level each application can support and agile designs, and
encourages hybrids that combine schemes based on different mathematical
foundations. Neither source shows an attack that reaches any parameter set in
use.

What this repository does in response: no named profile offers a lattice-only
group; `profile:post-quantum-hybrid` prefers category 5; `profile:cnsa-2` is
the category-5 hybrid with classical authentication until a composite exists;
and `isl inventory` and `isl probe` mark any lattice-alone algorithm
(`latticeAlone`).

IronWall and IronFortress are consumers of this stack, not members of it. The
stack is IronCrypto, IronProof, IronEvidence, IronKeys, IronPKI,
IronPrivacyGuard and IronSocketLayer.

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
