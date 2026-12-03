# Working with IronSocketLayer

Instructions for coding agents, whether you are *using* this library or
*changing* it. Humans may also find them useful.

## Before configuring a connection, ask

Do not assemble suites, groups and schemes from memory. Ask for the intent:

```console
$ isl recommend <intent> [--fips] [--post-quantum] [--mutual] --json
```

Intents: `intent:https-client`, `intent:api-server`,
`intent:agent-to-agent-mtls`, `intent:mcp-transport`, `intent:quic-client`,
`intent:quic-server`, `intent:fips-regulated`,
`intent:harvest-now-decrypt-later`, `intent:national-security-system`, `intent:avionics-dal-a`,
`intent:embedded-constrained`.

In code, build the configuration from the intent directly. It runs the same
selector, sets the profile and ALPN, and turns the intent's needs into
required properties (see below):

```rust
let config = ClientConfig::for_intent("intent:agent-to-agent-mtls", &IntentPolicy::default(), roots)?
    .with_identity(identity);          // a mutual intent does not validate without it
let server = ServerConfig::for_intent("intent:agent-to-agent-mtls", &IntentPolicy::default(), id)?
    .with_client_auth(ClientAuth::Required(PeerVerification::Roots(roots)));
```

`for_intent` returns `error:invalid-config` for an unknown intent or an
unavailable profile; it never falls back.

## When the answer is "unavailable", stop

Every profile is available in the default build, including `profile:cnsa-2`,
the exclusive national-security profile (SecP384r1MLKEM1024,
AES-256-GCM-SHA384, ECDSA P-384, with the FIPS gate on; never a lattice
algorithm alone). Do not add to it: a configuration under it that names
anything else is refused. A build without an
algorithm a profile needs reports it unavailable instead: built with
IronCrypto's `--cfg ic_approved_only` ([docs/APPROVED-ONLY.md](docs/APPROVED-ONLY.md)),
`profile:default`, `profile:compat` and `profile:post-quantum` are unavailable, and so is every
intent that selects them unless the policy asks for FIPS. If `recommend`
returns `unavailable` or `impossible`, report it to the user. **Do not substitute another profile.** Falling back is the downgrade
attack, performed by the agent itself.

## Never disable verification

There is no API for it, and do not write one. To reach a peer without a PKI,
pin its key: `ClientConfig::pinned(profile, &spki_der)`.

## Require what the task needs, before connecting

State the properties the task depends on in the configuration. The handshake
then fails with `error:policy-violation`, naming the missing property, before
any application data is sent or accepted:

```rust
let config = ClientConfig::new(Profile::PostQuantum, roots)?
    .require(&[Property::PostQuantumKeyExchange, Property::ServerAuthenticated]);
```

`validate()` refuses requirements that cannot be enforced in time: any
requirement together with 0-RTT, and mutual authentication without the means
to get it. Mutual authentication obtained later, with `request_client_auth`,
is checked on the report.

## Bound every wait

Over TCP, connect with time limits, so a silent or drip-feeding peer cannot
hang the agent:

```rust
let tls = TlsStream::connect_with(tcp, config, "example.com",
    Timeouts::new(Duration::from_secs(10), Duration::from_secs(30)))?;
```

The handshake limit is a deadline for the whole handshake. The idle limit
applies to each later read or write. Both fail with
`io::ErrorKind::TimedOut`; after an idle timeout the stream is still usable.

## Bind application authentication to the session

When an agent authenticates above TLS (a bearer token, a signed request, a
password exchange), include `conn.channel_binding()` (RFC 9266
`tls-exporter`, 32 bytes) in what is signed or checked. A credential bound
to one TLS session cannot be relayed through another. Both ends compute the
same value; there is none before the handshake completes.

## Rotate certificates before they expire

A session report carries `event:local-certificate-expiring` and
`event:peer-certificate-expiring` (detail: seconds left) when a certificate in
use expires within `common.expiry_warning`, 14 days by default, and
`localNotAfter` / `peerNotAfter` always. To rotate a server's identity, build a
new `ServerConfig` and use it for new connections; connections already open
keep the configuration they started with.

## Know what you gave up

`config.relaxations()`, and `relaxations` in every session report, list the
safe defaults a configuration gives up: `relaxation:revocation-off`,
`relaxation:early-data`, `relaxation:no-ech-grease`,
`relaxation:sni-fallback`, `relaxation:selfie-guard-off`. Do not set one
unless the task needs it, and say so to the user when you do.

## After connecting, check what you got

```rust
let r = conn.report();
assert!(r.has(Property::PostQuantumKeyExchange));   // if the task required it
```

To gate a privileged operation on the peer agent's identity without
requiring certificates from every client, configure the server with
`ClientAuth::OnDemand(...)`, call `Connection::request_client_auth()` before
the operation, and proceed only once the report has
`Property::MutualAuthentication`.

If the server name itself is sensitive, set `config.ech_configs` from the
host's DNS HTTPS record (`isl probe --ech` shows how) and assert
`Property::EncryptedClientHello`. On `error:ech-rejected`, reconnect with
`Connection::ech_retry_configs()`; never retry without ECH unless the user
agrees to expose the name.

If the task needs revocation checking, set `config.revocation =
Revocation::RequireStaple` and assert `Property::RevocationChecked`; the default
checks a staple only when the server sends one.

If the peer's certificates must carry a particular certificate policy, name
it: `config.common.certificate_policies =
CertificatePolicies::require(&[policy_oid])`, where the policy is the
contents of its object identifier. The handshake then fails with
`error:certificate-usage` unless that policy is valid for the peer's whole
path. Naming a policy without `require` only reports it
(`report.peer_policy`). Neither applies to a pinned peer.

Assert on properties, not on the absence of errors. A handshake that succeeded
with classical key exchange is a success for TLS and a failure for a task that
required post-quantum confidentiality.

## Inspect offline before connecting

Three MCP tools (and `isl` commands) need no network:
`inspect_certificate` (`isl inspect`) reads PEM certificates and gives the
`spkiSha256` a pin is made of; `verify_chain` (`isl verify`) validates a chain
against roots, with the error id and action on failure; `check_config`
(`isl check-config`) builds a configuration from a JSON description with the
library's own validation and lists its requirements and relaxations.

## When a connection fails, read the error id

Every `ironsocketlayer::Error` has an `id()` such as `error:unknown-ca`.
`isl explain <id> --json` (or the `explain_error` MCP tool) returns its
meaning and recovery steps. Errors with `retryable: false` do not get better by
retrying; `peer_fault: true` means the remote end is broken or hostile.

Branch on the action, not on prose: `conn.recovery()` (or `err.recovery()`)
is one of `recovery:retry`, `recovery:reconnect`,
`recovery:retry-with-ech-configs`, `recovery:fix-caller`, `recovery:ask-user`,
`recovery:stop`, `recovery:fix-environment`, `recovery:report-bug`. The same
id is `action` in `isl explain` and `isl probe` output. `ask-user` means a
trust or security decision: report it, do not resolve it yourself.

## Rules for changing this repository

- **No primitive is implemented here.** Every cipher, hash, MAC, KDF, curve,
  KEM and signature comes from IronCrypto through `src/crypto/`. If you need an
  algorithm IronCrypto lacks, add it there, with its ontology entry and
  self-test, not here.
- **No certificate rule is implemented here.** Parsing, path validation,
  name constraints, CRLs, OCSP responses and issuance are IronPKI's,
  re-exported as `ironsocketlayer::x509`. A change to how a certificate is
  read or judged goes there, with its requirement and test. What stays here
  is what a handshake does with the result: which algorithms a profile
  allows, the bounds a peer's chain is held to, pinning, the staple policy.
- **Zero third-party dependencies**, as in IronCrypto. IronCrypto and
  IronPKI are the only ones.
- **`no_std + alloc` first.** Anything needing `std` goes behind the `std`
  feature. Check: `cargo build -p ironsocketlayer --no-default-features --target thumbv7em-none-eabihf`.
- **Nothing panics on peer input.** Return `Error`. No `unwrap`, indexing or
  arithmetic that a peer controls without a bound. `tests/robustness.rs`
  mutates real flights; keep it passing.
- **`#![forbid(unsafe_code)]`** stays.
- **Every protocol element has an ontology entry**, implemented or not, and
  its `id()` matches. `tests/ontology_agreement.rs` fails if the code and the
  ontology disagree, including profile contents and order. Fix the
  disagreement; do not relax the test.
- **Every requirement is traced.** Tag new behaviour with a `REQ-AREA-NNN`
  in its doc comment, add the row to `docs/TRACEABILITY.md`, and name the test
  that verifies it. `tests/traceability.rs` enforces all three.
- **Test vectors come from the published standard.** If you cannot verify a
  value from an authoritative source, do not assert it; test against an
  independent implementation instead (`tests/openssl_interop.rs`).
- **Break the thing and confirm the test fails.** A test that passes on broken
  code verified nothing.

## Before you finish

```console
$ cargo test --workspace
$ cargo clippy --workspace --all-targets
$ cargo build -p ironsocketlayer --no-default-features --target thumbv7em-none-eabihf
$ cargo test -p ironsocketlayer --test openssl_interop -- --ignored --test-threads=1   # if openssl >= 3.5 is present
$ cargo test -p ironsocketlayer --test openssl_cnsa2 -- --ignored                       # likewise
$ cargo test -p ironsocketlayer --test openssl_cnsa1 -- --ignored                       # likewise
```

If you changed a parser or the state machine, fuzz it too (see
`fuzz/README.md`). A crash input goes into a regression test in
`tests/robustness.rs` along with the fix.

## Never claim certification

Neither this library nor IronCrypto is FIPS 140-3 validated or DO-178C
certified. Do not say or imply otherwise, anywhere. Reports carry
`"validated": false`, and that must not change until a certificate exists.
