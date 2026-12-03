//! Profiles: named, complete parameter sets, and the lists `ironsocketlayer`
//! configures itself from.
//!
//! The `pub const` slices below are the single source of truth: the
//! configuration builder in `ironsocketlayer` reads them rather than repeating
//! them, so a profile cannot say one thing here and do another there.

/// Whether a profile can be used in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileStatus {
    /// Every component is implemented.
    Available,
    /// A required component is not implemented. Do not substitute.
    Unavailable,
}

impl ProfileStatus {
    /// Stable identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unavailable => "unavailable",
        }
    }
}

/// A named parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// Stable identifier, `profile:` prefixed.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// One sentence.
    pub summary: &'static str,
    /// Whether it can be used.
    pub status: ProfileStatus,
    /// Why not, when unavailable.
    pub status_reason: &'static str,
    /// Cipher suites, most preferred first.
    pub suites: &'static [&'static str],
    /// Key-exchange groups, most preferred first. The first is sent as a key
    /// share.
    pub groups: &'static [&'static str],
    /// Signature schemes accepted and offered, most preferred first.
    /// PKCS#1 v1.5 schemes are accepted in certificates only.
    pub sigschemes: &'static [&'static str],
    /// Whether both sides must authenticate.
    pub mutual_auth_required: bool,
    /// Whether every algorithm is checked with `ic_fips::check`, and the
    /// module must be operational in approved mode.
    pub fips_gate: bool,
    /// Whether every negotiated group must be post-quantum.
    pub post_quantum_required: bool,
    /// Smallest RSA modulus accepted, in bits.
    pub min_rsa_bits: u16,
    /// Why this set.
    pub rationale: &'static str,
    /// Anything else worth knowing.
    pub notes: &'static str,
}

/// `profile:default` suites: AES-256-GCM first, ChaCha20-Poly1305 second,
/// no AES-128 (owner decision D5, 2026-12-03).
pub const DEFAULT_SUITES: &[&str] = &[
    "suite:tls-aes-256-gcm-sha384",
    "suite:tls-chacha20-poly1305-sha256",
];
/// `profile:default` groups (a server's, and a client's first): CNSA first, post-quantum fallback. The CNSA 2.0
/// hybrid first (the same first choice as `profile:cnsa-2`), then
/// X25519MLKEM768, which browsers and other current stacks offer. Never a
/// classical-only group and never a lattice group alone.
pub const DEFAULT_GROUPS: &[&str] = &["group:secp384r1mlkem1024", "group:x25519mlkem768"];
/// `profile:default` signature schemes. Ours first: ECDSA P-384 (owner
/// decision D3) and ML-DSA-87. What follows is accepted from a peer only,
/// because the public web PKI is still classical; each acceptance is named in
/// the session report (`classicalAcceptances`).
pub const DEFAULT_SIGSCHEMES: &[&str] = &[
    "sigscheme:ecdsa-secp384r1-sha384",
    "sigscheme:mldsa87",
    "sigscheme:mldsa65",
    "sigscheme:ecdsa-secp256r1-sha256",
    "sigscheme:ed25519",
    "sigscheme:ecdsa-secp521r1-sha512",
    "sigscheme:rsa-pss-rsae-sha256",
    "sigscheme:rsa-pss-rsae-sha384",
    "sigscheme:rsa-pss-rsae-sha512",
    "sigscheme:rsa-pkcs1-sha256",
    "sigscheme:rsa-pkcs1-sha384",
    "sigscheme:rsa-pkcs1-sha512",
];

/// Groups a `profile:default` *client* appends after `DEFAULT_GROUPS` (owner
/// amendment D5a): classical-only key exchange as a flagged last resort, when
/// the server offers no post-quantum hybrid. Servers do not offer them.
pub const DEFAULT_CLIENT_FALLBACK_GROUPS: &[&str] =
    &["group:secp384r1", "group:x25519", "group:secp256r1"];

/// `profile:compat` suites: what `profile:default` was before D5.
pub const COMPAT_SUITES: &[&str] = &[
    "suite:tls-aes-256-gcm-sha384",
    "suite:tls-chacha20-poly1305-sha256",
    "suite:tls-aes-128-gcm-sha256",
];
/// `profile:compat` groups: the hybrid first, classical fallback kept.
pub const COMPAT_GROUPS: &[&str] = &[
    "group:x25519mlkem768",
    "group:x25519",
    "group:secp384r1",
    "group:secp256r1",
];
/// `profile:compat` signature schemes, classical first.
pub const COMPAT_SIGSCHEMES: &[&str] = &[
    "sigscheme:ecdsa-secp256r1-sha256",
    "sigscheme:ed25519",
    "sigscheme:ecdsa-secp384r1-sha384",
    "sigscheme:ecdsa-secp521r1-sha512",
    "sigscheme:rsa-pss-rsae-sha256",
    "sigscheme:rsa-pss-rsae-sha384",
    "sigscheme:rsa-pss-rsae-sha512",
    "sigscheme:mldsa65",
    "sigscheme:mldsa87",
    "sigscheme:rsa-pkcs1-sha256",
    "sigscheme:rsa-pkcs1-sha384",
    "sigscheme:rsa-pkcs1-sha512",
];

/// `profile:post-quantum` suites.
pub const POST_QUANTUM_SUITES: &[&str] = &[
    "suite:tls-aes-256-gcm-sha384",
    "suite:tls-chacha20-poly1305-sha256",
    "suite:tls-aes-128-gcm-sha256",
];
/// `profile:post-quantum` groups: hybrids only. Classical-only and
/// lattice-only groups are refused.
pub const POST_QUANTUM_GROUPS: &[&str] = &["group:x25519mlkem768", "group:secp256r1mlkem768"];
/// `profile:post-quantum-hybrid` groups, with the category-5 hybrid first.
pub const POST_QUANTUM_HYBRID_GROUPS: &[&str] = &[
    "group:secp384r1mlkem1024",
    "group:x25519mlkem768",
    "group:secp256r1mlkem768",
];
/// `profile:post-quantum` signature schemes, ML-DSA first.
pub const POST_QUANTUM_SIGSCHEMES: &[&str] = &[
    "sigscheme:mldsa65",
    "sigscheme:mldsa87",
    "sigscheme:ecdsa-secp256r1-sha256",
    "sigscheme:ed25519",
    "sigscheme:ecdsa-secp384r1-sha384",
    "sigscheme:ecdsa-secp521r1-sha512",
    "sigscheme:rsa-pss-rsae-sha256",
    "sigscheme:rsa-pss-rsae-sha384",
    "sigscheme:rsa-pss-rsae-sha512",
    "sigscheme:rsa-pkcs1-sha256",
    "sigscheme:rsa-pkcs1-sha384",
    "sigscheme:rsa-pkcs1-sha512",
];

/// `profile:fips-140-3` suites.
pub const FIPS_SUITES: &[&str] = &[
    "suite:tls-aes-256-gcm-sha384",
    "suite:tls-aes-128-gcm-sha256",
];
/// `profile:fips-140-3` groups.
pub const FIPS_GROUPS: &[&str] = &[
    "group:secp256r1mlkem768",
    "group:secp256r1",
    "group:secp384r1",
    "group:secp521r1",
];
/// `profile:fips-140-3` signature schemes.
pub const FIPS_SIGSCHEMES: &[&str] = &[
    "sigscheme:ecdsa-secp256r1-sha256",
    "sigscheme:ecdsa-secp384r1-sha384",
    "sigscheme:ecdsa-secp521r1-sha512",
    "sigscheme:rsa-pss-rsae-sha256",
    "sigscheme:rsa-pss-rsae-sha384",
    "sigscheme:rsa-pss-rsae-sha512",
    "sigscheme:mldsa65",
    "sigscheme:mldsa87",
    "sigscheme:rsa-pkcs1-sha256",
    "sigscheme:rsa-pkcs1-sha384",
    "sigscheme:rsa-pkcs1-sha512",
];

/// `profile:cnsa-1` suites.
pub const CNSA1_SUITES: &[&str] = &["suite:tls-aes-256-gcm-sha384"];
/// `profile:cnsa-1` groups.
pub const CNSA1_GROUPS: &[&str] = &["group:secp384r1"];
/// `profile:cnsa-1` signature schemes.
pub const CNSA1_SIGSCHEMES: &[&str] = &[
    "sigscheme:ecdsa-secp384r1-sha384",
    "sigscheme:rsa-pss-rsae-sha384",
    "sigscheme:rsa-pkcs1-sha384",
];

/// `profile:cnsa-2` suites: AES-256-GCM with SHA-384.
pub const CNSA2_SUITES: &[&str] = &["suite:tls-aes-256-gcm-sha384"];
/// `profile:cnsa-2` groups: the RFC 10024 hybrid of P-384 and ML-KEM-1024,
/// never ML-KEM-1024 alone.
pub const CNSA2_GROUPS: &[&str] = &["group:secp384r1mlkem1024"];
/// `profile:cnsa-2` signature schemes: ECDSA P-384 with SHA-384, in the
/// handshake and in every certificate on the path, until a composite
/// ML-DSA-87 + ECDSA-P384 scheme has a TLS code point. Never ML-DSA-87 alone.
pub const CNSA2_SIGSCHEMES: &[&str] = &["sigscheme:ecdsa-secp384r1-sha384"];

/// `profile:dal-a` suites.
pub const DAL_A_SUITES: &[&str] = &["suite:tls-aes-256-gcm-sha384"];
/// `profile:dal-a` groups.
pub const DAL_A_GROUPS: &[&str] = &["group:secp384r1"];
/// `profile:dal-a` signature schemes.
pub const DAL_A_SIGSCHEMES: &[&str] = &["sigscheme:ecdsa-secp384r1-sha384"];

const NOT_VALIDATED: &str = "IronCrypto implements the FIPS 140-3 operational discipline but is NOT CMVP-validated. This profile restricts IronSocketLayer to approved algorithms and routes them through the ic_fips gate; it does not make a deployment FIPS-validated.";

/// The status of a profile that needs an algorithm IronCrypto leaves out of a
/// build with `--cfg ic_approved_only`: unavailable there, and refused, never
/// narrowed to what remains.
const NEEDS_UNAPPROVED: ProfileStatus = if cfg!(ic_approved_only) {
    ProfileStatus::Unavailable
} else {
    ProfileStatus::Available
};

/// Why, in that build.
const NEEDS_UNAPPROVED_REASON: &str = if cfg!(ic_approved_only) {
    "This build was compiled with --cfg ic_approved_only, which leaves out X25519, Ed25519 and ChaCha20-Poly1305; this profile names them. Use profile:fips-140-3, profile:cnsa-1, profile:cnsa-2 or profile:dal-a if the task allows, and do not substitute without asking."
} else {
    ""
};

/// Every profile.
pub static PROFILES: &[Profile] = &[
    Profile {
        id: "profile:default",
        name: "Default (CNSA first, post-quantum fallback)",
        summary: "What you get when nothing is chosen: SecP384r1MLKEM1024 first, X25519MLKEM768 as the fallback, AES-256-GCM first. A server never accepts classical-only key exchange; a client may fall back to it as a flagged last resort. Not the exclusive national-security profile.",
        status: NEEDS_UNAPPROVED,
        status_reason: NEEDS_UNAPPROVED_REASON,
        suites: DEFAULT_SUITES,
        groups: DEFAULT_GROUPS,
        sigschemes: DEFAULT_SIGSCHEMES,
        mutual_auth_required: false,
        fips_gate: false,
        post_quantum_required: true,
        min_rsa_bits: 2048,
        rationale: "Owner decision D5 (2026-12-03), following NSA CSA PP-26-4956: prefer the CNSA 2.0 hybrid (ML-KEM-1024 with P-384, RFC 10024) and accept another post-quantum hybrid, X25519MLKEM768, which current browsers offer, so internet interoperability stays. Our own keys default to ECDSA P-384. Key establishment is never classical-only in a server; a client may fall back to it, flagged (D5a). Classical peer signatures (ECDSA P-256, Ed25519, RSA) are still verified because the public web PKI is classical; each one accepted shows in the session report under classicalAcceptances.",
        notes: "A session that lands on X25519MLKEM768, or accepts a classical peer signature, did not reach CNSA 2.0; the SessionReport's cnsaDiagnostic member says what was negotiated, why, and recommends the CNSA option. Owner amendment D5a: a client (not a server) also appends P-384, X25519 and P-256 (DEFAULT_CLIENT_FALLBACK_GROUPS), so it can reach a server with no post-quantum hybrid; such a session is reported NOT QUANTUM-SAFE. A server under this profile offers the hybrids only and refuses a classical-only client. TLS 1.2 is not implemented, so there is no TLS 1.2 last resort. Opt back to the previous behaviour, explicitly, with profile:compat. profile:cnsa-2 is the exclusive profile (CSA action 5).",
    },
    Profile {
        id: "profile:compat",
        name: "Compatibility (classical fallback)",
        summary: "The pre-0.9 default: X25519MLKEM768 first with classical groups kept, AES-128 offered. Explicit opt-in; it can end a session with no post-quantum protection.",
        status: NEEDS_UNAPPROVED,
        status_reason: NEEDS_UNAPPROVED_REASON,
        suites: COMPAT_SUITES,
        groups: COMPAT_GROUPS,
        sigschemes: COMPAT_SIGSCHEMES,
        mutual_auth_required: false,
        fips_gate: false,
        post_quantum_required: false,
        min_rsa_bits: 2048,
        rationale: "For a peer that offers no post-quantum hybrid: X25519MLKEM768 first protects against harvest-now-decrypt-later where the peer supports it; classical groups remain so every TLS 1.3 server still connects.",
        notes: "A peer that picks a classical group is accepted; the SessionReport records that the session is not post-quantum. Choosing this profile is the opt-out from the CNSA-first default and it is a downgrade: do not select it to get around a refusal without asking the user.",
    },
    Profile {
        id: "profile:post-quantum",
        name: "Post-quantum",
        summary: "Refuses any session whose key exchange is not a post-quantum hybrid.",
        status: NEEDS_UNAPPROVED,
        status_reason: NEEDS_UNAPPROVED_REASON,
        suites: POST_QUANTUM_SUITES,
        groups: POST_QUANTUM_GROUPS,
        sigschemes: POST_QUANTUM_SIGSCHEMES,
        mutual_auth_required: false,
        fips_gate: false,
        post_quantum_required: true,
        min_rsa_bits: 2048,
        rationale: "Traffic recorded today can be decrypted once a quantum computer exists; only an ML-KEM component prevents that, and each group pairs it with ECDHE so the session stays secure if either holds. AES-256 keeps 128-bit strength against Grover.",
        notes: "Authentication is still classical unless the peer uses ML-DSA certificates; an attacker needs a quantum computer during the handshake to exploit that, not afterwards.",
    },
    Profile {
        id: "profile:post-quantum-hybrid",
        name: "Post-quantum hybrid",
        summary: "Requires RFC 10024 hybrid key exchange on every TLS 1.3 or QUIC connection.",
        status: NEEDS_UNAPPROVED,
        status_reason: NEEDS_UNAPPROVED_REASON,
        suites: POST_QUANTUM_SUITES,
        groups: POST_QUANTUM_HYBRID_GROUPS,
        sigschemes: POST_QUANTUM_SIGSCHEMES,
        mutual_auth_required: false,
        fips_gate: false,
        post_quantum_required: true,
        min_rsa_bits: 2048,
        rationale: "Each group combines an ECDHE exchange and ML-KEM. SecP384r1MLKEM1024 is preferred, with the category-3 hybrids available for interoperability.",
        notes: "0-RTT is refused so application data uses keys derived from a fresh hybrid exchange. Authentication depends on the configured and negotiated signature schemes.",
    },
    Profile {
        id: "profile:fips-140-3",
        name: "FIPS 140-3",
        summary: "Approved algorithms only, each checked through the IronCrypto FIPS module in approved mode.",
        status: ProfileStatus::Available,
        status_reason: "",
        suites: FIPS_SUITES,
        groups: FIPS_GROUPS,
        sigschemes: FIPS_SIGSCHEMES,
        mutual_auth_required: false,
        fips_gate: true,
        post_quantum_required: false,
        min_rsa_bits: 2048,
        rationale: "SP 800-52r2 suites and groups; SecP256r1MLKEM768 first because both of its components are approved.",
        notes: NOT_VALIDATED,
    },
    Profile {
        id: "profile:cnsa-1",
        name: "CNSA 1.0",
        summary: "The NSA Commercial National Security Algorithm suite 1.0: AES-256, P-384, SHA-384.",
        status: ProfileStatus::Available,
        status_reason: "",
        suites: CNSA1_SUITES,
        groups: CNSA1_GROUPS,
        sigschemes: CNSA1_SIGSCHEMES,
        mutual_auth_required: false,
        fips_gate: true,
        post_quantum_required: false,
        min_rsa_bits: 3072,
        rationale: "CNSA 1.0 as profiled for TLS 1.3 by RFC 9151: one suite, P-384, and SHA-384 signatures, with PKCS#1 v1.5 on certificates only (section 5.2). RSA keys on a peer's chain must be 3072 or 4096 bits with an exponent above 2^16; early data and authentication by an external PSK alone are refused. It is the transitional baseline until CNSA 2.0.",
        notes: NOT_VALIDATED,
    },
    Profile {
        id: "profile:cnsa-2",
        name: "National security (CNSA hybrid)",
        summary: "The exclusive national-security profile: SecP384r1MLKEM1024, AES-256-GCM-SHA384 and ECDSA P-384, built from CNSA 2.0 and CNSA 1.0 algorithms, never a lattice algorithm alone.",
        status: ProfileStatus::Available,
        status_reason: "",
        suites: CNSA2_SUITES,
        groups: CNSA2_GROUPS,
        sigschemes: CNSA2_SIGSCHEMES,
        mutual_auth_required: false,
        fips_gate: true,
        post_quantum_required: true,
        min_rsa_bits: 3072,
        rationale: "Key exchange is ML-KEM-1024 (CNSA 2.0, NSA CSA PP-26-4956 Table I) combined with P-384 ECDH (CNSA 1.0, Table II) as RFC 10024's SecP384r1MLKEM1024, the form the CSA's action 2 names for a hybrid. Authentication is ECDSA P-384 with SHA-384 on every signature until a composite ML-DSA-87 + ECDSA-P384 scheme has a TLS code point; ML-DSA-87 alone is not accepted. The profile is exclusive: a configuration may narrow it but not add to it, and every algorithm passes the FIPS gate. The peer needs a P-384 certificate chain.",
        notes: "This is a stricter local policy built from CNSA 2.0 and CNSA 1.0 algorithms, not CNSA 2.0 conformance by itself. IronCrypto implements the FIPS 140-3 operational discipline but is NOT CMVP-validated; this profile does not make a deployment FIPS-validated.",
    },
    Profile {
        id: "profile:dal-a",
        name: "DO-178C DAL-A restricted",
        summary: "One suite, one group, one signature scheme, mutual authentication, FIPS gate on.",
        status: ProfileStatus::Available,
        status_reason: "",
        suites: DAL_A_SUITES,
        groups: DAL_A_GROUPS,
        sigschemes: DAL_A_SIGSCHEMES,
        mutual_auth_required: true,
        fips_gate: true,
        post_quantum_required: false,
        min_rsa_bits: 3072,
        rationale: "DAL-A requires MC/DC structural coverage of every executable decision. Fixing the parameter set removes the negotiation branches that would otherwise each need coverage and verification evidence, and mutual authentication removes anonymous-client paths. Fewer reachable branches is less certification evidence to produce and review.",
        notes: "This profile is designed to support a DO-178C DAL-A certification effort. It is not a certification: DAL-A is granted to a specific airborne system by a certification authority, with evidence (plans, requirements trace, reviews, MC/DC coverage, tool qualification) produced for that system. IronSocketLayer has not been certified at any level.",
    },
];

/// Look up a profile by id.
pub fn get(id: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.id == id)
}
