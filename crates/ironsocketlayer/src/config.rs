//! Configuration: profiles first, knobs second.
//!
//! An agent should not assemble a TLS configuration from primitives any more
//! than it should pick a cipher from memory. It names a [`Profile`] — or an
//! intent, which the ontology maps to one — and gets the suites, groups and
//! schemes that profile defines, already checked against this build and, when
//! the profile demands it, against the FIPS module.
//!
//! There is deliberately **no option to disable certificate verification**.
//! An agent that needs to talk to a peer without a PKI pins the peer's public
//! key ([`PeerVerification::PinnedSpki`]), which is both stricter than a CA
//! chain and easier to provision.
//!
//! Requirement trace: `REQ-CFG-001` (a profile's lists equal the ontology's),
//! `REQ-CFG-002` (nothing unimplemented is ever offered),
//! `REQ-CFG-003` (FIPS profiles refuse to build unless the module is
//! operational in approved mode and every algorithm passes `ic_fips::check`),
//! `REQ-CFG-004` (an unavailable profile is an error, never a substitute).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use ic_core::traits::RandomSource;

use crate::crypto::sign::{SigningKey, VERIFY_SCHEMES};
use crate::crypto::{kx, HashAlg};
use crate::enums::{CipherSuite, NamedGroup, SignatureScheme};
use crate::error::{Error, ErrorKind, Result};
use crate::record::{suite_params, IMPLEMENTED_SUITES};
use crate::report::Property;

/// Requirements stated on top of an intent: FIPS, post-quantum key exchange,
/// mutual authentication. The ontology's selector type, re-exported.
pub use isl_ontology::select::Policy as IntentPolicy;

/// A safe default this configuration deliberately gives up. Each is
/// legitimate somewhere; listing them lets a supervising agent or a reviewer
/// see at once what a configuration, and every session made with it, has
/// weakened. REQ-CFG-006.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Relaxation {
    /// The client neither asks for nor checks revocation status.
    RevocationOff,
    /// 0-RTT early data: replayable by an attacker, and sent or accepted
    /// before the handshake has authenticated anything.
    EarlyData,
    /// A client without ECH configurations sends no GREASE, so its use of
    /// ECH elsewhere stands out.
    NoEchGrease,
    /// The server presents its default certificate for a server name it
    /// does not hold.
    SniFallback,
    /// The server accepts an external-PSK ClientHello its own process sent
    /// (the Selfie reflection).
    SelfieGuardOff,
}

impl Relaxation {
    /// Stable identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::RevocationOff => "relaxation:revocation-off",
            Self::EarlyData => "relaxation:early-data",
            Self::NoEchGrease => "relaxation:no-ech-grease",
            Self::SniFallback => "relaxation:sni-fallback",
            Self::SelfieGuardOff => "relaxation:selfie-guard-off",
        }
    }
}

/// What an intent asks of a configuration. REQ-CFG-005.
struct IntentPlan {
    profile: Profile,
    alpn: Vec<Vec<u8>>,
    post_quantum: bool,
    fips: bool,
    mutual: bool,
}

/// Run the ontology's selector for `intent` under `policy`. It never
/// substitutes a weaker profile: an unknown intent, a profile this build
/// lacks, or requirements no profile meets is an error. REQ-CFG-005.
fn plan_intent(intent: &str, policy: &IntentPolicy) -> Result<IntentPlan> {
    use isl_ontology::select::NoRecommendation as No;
    let rec = isl_ontology::select::recommend(intent, policy).map_err(|e| match e {
        No::UnknownIntent => Error::new(ErrorKind::InvalidConfig, "unknown intent"),
        No::Unavailable { .. } => Error::new(
            ErrorKind::InvalidConfig,
            "profile unavailable in this build; do not substitute",
        ),
        No::Impossible { reason } => Error::new(ErrorKind::InvalidConfig, reason),
    })?;
    let profile = Profile::from_id(rec.profile.id).ok_or(Error::new(
        ErrorKind::Internal,
        "recommended profile unknown",
    ))?;
    Ok(IntentPlan {
        profile,
        alpn: rec
            .intent
            .alpn
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect(),
        post_quantum: policy.require_post_quantum || rec.intent.post_quantum,
        fips: policy.require_fips || rec.intent.fips,
        mutual: rec.mutual_auth,
    })
}

impl IntentPlan {
    /// The properties every connection made for this intent must have.
    fn required(&self, client: bool) -> Vec<Property> {
        let mut out = Vec::new();
        if client {
            out.push(Property::ServerAuthenticated);
        }
        if self.post_quantum {
            out.push(Property::PostQuantumKeyExchange);
        }
        if self.fips {
            out.push(Property::FipsApprovedAlgorithms);
        }
        if self.mutual {
            out.push(Property::MutualAuthentication);
        }
        out
    }
}
use crate::x509::RootStore;

/// A named security profile. Each corresponds to a `profile:*` ontology entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Profile {
    /// What you get when nothing is chosen: CNSA first, post-quantum
    /// fallback (owner decision D5, 2026-12-03; NSA CSA PP-26-4956). The
    /// first choices are [`Self::Cnsa2`]'s: SecP384r1MLKEM1024, then
    /// TLS_AES_256_GCM_SHA384, and our own keys are ECDSA P-384. After them
    /// come X25519MLKEM768 (what browsers offer) and ChaCha20-Poly1305, so
    /// internet interoperability stays. Never classical-only key exchange,
    /// never a lattice group alone, never AES-128. Peer signatures may still
    /// be classical, because the public web PKI is; each such acceptance is
    /// named in the session report. Not exclusive: that is [`Self::Cnsa2`].
    /// [`Self::Compat`] is the explicit way back to the old behaviour.
    /// A client, and only a client, appends P-384, X25519 and P-256 after the
    /// hybrids ([`Self::client_fallback_groups`], owner amendment D5a): it
    /// connects to a server with no post-quantum hybrid, and the session
    /// report says it is not quantum-safe. A server under the default offers
    /// the two hybrids only. `REQ-CFG-013`.
    Default,
    /// The behaviour of [`Self::Default`] before D5, kept as an explicit
    /// opt-in: X25519MLKEM768 first, classical groups kept as the fallback,
    /// AES-128 offered. A session can end with no post-quantum protection;
    /// choosing this profile is a downgrade from the default.
    Compat,
    /// Hybrid post-quantum key exchange only (X25519MLKEM768 or
    /// SecP256r1MLKEM768); classical-only and lattice-only groups refused.
    PostQuantum,
    /// Hybrid post-quantum key exchange only, with 0-RTT disabled.
    PostQuantumHybrid,
    /// Only algorithms IronCrypto's FIPS module approves, with the module
    /// gate enforced. IronCrypto is **not** CMVP-validated.
    Fips140_3,
    /// CNSA 1.0: P-384 and AES-256.
    Cnsa1,
    /// The national-security profile, hybrid and exclusive (`REQ-CFG-012`):
    /// SecP384r1MLKEM1024 (ML-KEM-1024 from CNSA 2.0 with P-384 from CNSA
    /// 1.0, RFC 10024), TLS_AES_256_GCM_SHA384, and ECDSA P-384 with SHA-384
    /// for every signature, handshake and certificate, nothing else. Never a
    /// lattice algorithm alone: ML-KEM-1024 only inside the hybrid, and no
    /// ML-DSA-87 alone. The composite ML-DSA-87 + ECDSA-P384 signature joins
    /// the scheme list once IronCrypto has it and TLS has a code point for it
    /// (see [`Self::schemes`]). Its id stays `profile:cnsa-2`.
    Cnsa2,
    /// A deliberately narrow profile for DO-178C DAL-A programmes: one suite,
    /// one group, one scheme, mutual authentication, FIPS gate on.
    DalA,
}

impl Profile {
    /// Every profile.
    pub const ALL: &'static [Profile] = &[
        Self::Default,
        Self::Compat,
        Self::PostQuantum,
        Self::PostQuantumHybrid,
        Self::Fips140_3,
        Self::Cnsa1,
        Self::Cnsa2,
        Self::DalA,
    ];

    /// Ontology identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Default => "profile:default",
            Self::Compat => "profile:compat",
            Self::PostQuantum => "profile:post-quantum",
            Self::PostQuantumHybrid => "profile:post-quantum-hybrid",
            Self::Fips140_3 => "profile:fips-140-3",
            Self::Cnsa1 => "profile:cnsa-1",
            Self::Cnsa2 => "profile:cnsa-2",
            Self::DalA => "profile:dal-a",
        }
    }

    /// Look up by ontology identifier.
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.id() == id)
    }

    /// Cipher suites, in preference order.
    /// None for a profile this build does not provide ([`Self::available`]).
    pub const fn suites(self) -> &'static [CipherSuite] {
        if !self.available() {
            return &[];
        }
        use CipherSuite as C;
        match self {
            // D5: AES-256-GCM first, ChaCha20-Poly1305 second, no AES-128.
            Self::Default => &[C::TlsAes256GcmSha384, C::TlsChaCha20Poly1305Sha256],
            // AES-256 first here too: AES-128 stays offered, so a peer that
            // prefers it still gets it.
            Self::Compat | Self::PostQuantum | Self::PostQuantumHybrid => &[
                C::TlsAes256GcmSha384,
                C::TlsChaCha20Poly1305Sha256,
                C::TlsAes128GcmSha256,
            ],
            Self::Fips140_3 => &[C::TlsAes256GcmSha384, C::TlsAes128GcmSha256],
            Self::Cnsa1 | Self::Cnsa2 | Self::DalA => &[C::TlsAes256GcmSha384],
        }
    }

    /// Key exchange groups, in preference order.
    /// None for a profile this build does not provide ([`Self::available`]).
    pub const fn groups(self) -> &'static [NamedGroup] {
        if !self.available() {
            return &[];
        }
        use NamedGroup as G;
        match self {
            // D5: CNSA first, post-quantum fallback. Both are hybrids and
            // both carry a key share, so a peer that offers only the second
            // costs no round trip. No classical-only group.
            Self::Default => &[G::SecP384r1MlKem1024, G::X25519MlKem768],
            // The pre-D5 default: the hybrid first, with classical fallback
            // for classical peers. X25519 carries the second key share; P-384
            // is listed before P-256 because neither carries a share, so the
            // order costs no round trip.
            Self::Compat => &[G::X25519MlKem768, G::X25519, G::Secp384r1, G::Secp256r1],
            // No lattice-only group: ML-KEM-768 alone was dropped after the
            // 2026-11-30 module-lattice result (rule `no-lattice-alone`).
            Self::PostQuantum => &[G::X25519MlKem768, G::SecP256r1MlKem768],
            Self::PostQuantumHybrid => &[
                G::SecP384r1MlKem1024,
                G::X25519MlKem768,
                G::SecP256r1MlKem768,
            ],
            Self::Fips140_3 => &[
                G::SecP256r1MlKem768,
                G::Secp256r1,
                G::Secp384r1,
                G::Secp521r1,
            ],
            Self::Cnsa1 | Self::DalA => &[G::Secp384r1],
            // REQ-CFG-012: the hybrid only, never ML-KEM-1024 alone.
            Self::Cnsa2 => &[G::SecP384r1MlKem1024],
        }
    }

    /// Signature schemes accepted from the peer (handshake and certificates).
    /// None for a profile this build does not provide ([`Self::available`]).
    pub const fn schemes(self) -> &'static [SignatureScheme] {
        if !self.available() {
            return &[];
        }
        use SignatureScheme as S;
        match self {
            // D5: the schemes we sign with first (ECDSA P-384, D3; ML-DSA-87),
            // then the classical ones accepted from a peer only, because the
            // public web PKI is classical. Each acceptance is reported
            // (`SessionReport::classical_acceptances`).
            Self::Default => &[
                S::EcdsaSecp384r1Sha384,
                S::MlDsa87,
                S::MlDsa65,
                S::EcdsaSecp256r1Sha256,
                S::Ed25519,
                S::EcdsaSecp521r1Sha512,
                S::RsaPssRsaeSha256,
                S::RsaPssRsaeSha384,
                S::RsaPssRsaeSha512,
                S::RsaPkcs1Sha256,
                S::RsaPkcs1Sha384,
                S::RsaPkcs1Sha512,
            ],
            Self::Compat => &[
                S::EcdsaSecp256r1Sha256,
                S::Ed25519,
                S::EcdsaSecp384r1Sha384,
                S::EcdsaSecp521r1Sha512,
                S::RsaPssRsaeSha256,
                S::RsaPssRsaeSha384,
                S::RsaPssRsaeSha512,
                S::MlDsa65,
                S::MlDsa87,
                S::RsaPkcs1Sha256,
                S::RsaPkcs1Sha384,
                S::RsaPkcs1Sha512,
            ],
            Self::PostQuantum | Self::PostQuantumHybrid => &[
                S::MlDsa65,
                S::MlDsa87,
                S::EcdsaSecp256r1Sha256,
                S::Ed25519,
                S::EcdsaSecp384r1Sha384,
                S::EcdsaSecp521r1Sha512,
                S::RsaPssRsaeSha256,
                S::RsaPssRsaeSha384,
                S::RsaPssRsaeSha512,
                S::RsaPkcs1Sha256,
                S::RsaPkcs1Sha384,
                S::RsaPkcs1Sha512,
            ],
            Self::Fips140_3 => &[
                S::EcdsaSecp256r1Sha256,
                S::EcdsaSecp384r1Sha384,
                S::EcdsaSecp521r1Sha512,
                S::RsaPssRsaeSha256,
                S::RsaPssRsaeSha384,
                S::RsaPssRsaeSha512,
                S::MlDsa65,
                S::MlDsa87,
                S::RsaPkcs1Sha256,
                S::RsaPkcs1Sha384,
                S::RsaPkcs1Sha512,
            ],
            Self::Cnsa1 => &[
                S::EcdsaSecp384r1Sha384,
                S::RsaPssRsaeSha384,
                S::RsaPkcs1Sha384,
            ],
            Self::DalA => &[S::EcdsaSecp384r1Sha384],
            // REQ-CFG-012: ECDSA P-384 until a composite exists, never
            // ML-DSA-87 alone. The hook for the composite: once IronCrypto
            // has MLDSA87-ECDSA-P384-SHA512 (draft-ietf-lamps-pq-composite-sigs)
            // and TLS has a code point for it, add that scheme here, first;
            // IronPKI's CNSA policy (`x509::check_cnsa_keys`) accepts its key; add it
            // to the allow-list in `tests/cnsa_exclusive.rs`, which
            // enumerates this list and fails on anything it does not name.
            Self::Cnsa2 => &[S::EcdsaSecp384r1Sha384],
        }
    }

    /// Whether this is a CNSA profile, whose TLS profiles (RFC 9151 for
    /// CNSA 1.0, draft-becker-cnsa2-tls-profile for 2.0) forbid early data
    /// and authentication by an external PSK alone. `REQ-CFG-007`.
    ///
    /// A CNSA profile is also exclusive (`REQ-CFG-012`, NSA CSA PP-26-4956
    /// action 5, "configure the product to exclusively use the approved
    /// cryptography profile"): a configuration may narrow its suites, groups
    /// and schemes but not add to them.
    pub const fn is_cnsa(self) -> bool {
        matches!(self, Self::Cnsa1 | Self::Cnsa2)
    }

    /// Whether the IronCrypto FIPS module gate is enforced.
    /// CNSA suites are for National Security Systems, which require
    /// FIPS-approved algorithms, so both CNSA profiles are gated too.
    pub const fn requires_fips(self) -> bool {
        matches!(
            self,
            Self::Fips140_3 | Self::Cnsa1 | Self::Cnsa2 | Self::DalA
        )
    }

    /// Whether the peer must authenticate with a certificate on both sides.
    pub const fn requires_mutual_auth(self) -> bool {
        matches!(self, Self::DalA)
    }

    /// Smallest RSA modulus accepted, in bits.
    pub const fn min_rsa_bits(self) -> usize {
        match self {
            Self::Cnsa1 | Self::Cnsa2 | Self::DalA => 3072,
            _ => 2048,
        }
    }

    /// Groups a *client* appends after [`Self::groups`]: the last resort of
    /// [`Self::Default`], connecting with classical-only key exchange when the
    /// server offers no post-quantum hybrid (owner amendment D5a,
    /// 2026-12-03): P-384, X25519, P-256, in that order. Servers never
    /// offer them under the default, and the exclusive profiles have none.
    /// A session that ends on one is reported as not quantum-safe
    /// (`SessionReport::cnsa_diagnostic`). TLS 1.2, the other half of D5a's
    /// last resort, is not implemented here, so there is no such fallback.
    pub const fn client_fallback_groups(self) -> &'static [NamedGroup] {
        match self {
            Self::Default => &[
                NamedGroup::Secp384r1,
                NamedGroup::X25519,
                NamedGroup::Secp256r1,
            ],
            _ => &[],
        }
    }

    /// Whether a client under this profile sends a GREASE
    /// `encrypted_client_hello` when it has no ECH configuration. Off under
    /// the exclusive CNSA profiles: GREASE would put an extension carrying
    /// HPKE over X25519 on the wire, outside the profile (`REQ-CFG-012`,
    /// owner decision D5). The default profile is unchanged: on.
    pub const fn sends_ech_grease(self) -> bool {
        !self.is_cnsa()
    }

    /// Whether this build can provide the profile at all. `REQ-CFG-004`.
    ///
    /// A build without an algorithm a profile needs refuses the profile
    /// rather than substituting another, or narrowing it to what remains, as
    /// this build did for CNSA 2.0 before IronCrypto had ML-DSA-87.
    ///
    /// Every profile is available in the default build. In a build with
    /// `--cfg ic_approved_only`, where IronCrypto leaves out X25519, Ed25519
    /// and ChaCha20-Poly1305, the default and both post-quantum profiles, which
    /// name them, are not; the FIPS 140-3, CNSA 1.0, CNSA 2.0 and DAL-A
    /// profiles, which use only approved algorithms, are. `REQ-APPR-001`.
    pub const fn available(self) -> bool {
        !(cfg!(ic_approved_only)
            && matches!(
                self,
                Self::Default | Self::Compat | Self::PostQuantum | Self::PostQuantumHybrid
            ))
    }

    /// How many key shares a client sends in its first flight. Two for the
    /// default profile, SecP384r1MLKEM1024 and X25519MLKEM768, so a peer
    /// that offers only the second does not cost a HelloRetryRequest; two for
    /// the compatibility profile, the hybrid and X25519.
    pub const fn initial_key_shares(self) -> usize {
        match self {
            Self::Default | Self::Compat => 2,
            _ => 1,
        }
    }
}

/// Returns the current time in Unix seconds.
pub type Clock = fn() -> u64;

/// Creates a random source for one connection.
pub type RngFactory = fn() -> Result<Box<dyn RandomSource + Send>>;

#[cfg(feature = "std")]
fn system_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(feature = "std")]
fn os_rng() -> Result<Box<dyn RandomSource + Send>> {
    let rng = ic_drbg::Rng::from_os().map_err(|e| Error::entropy(e, "OS entropy unavailable"))?;
    Ok(Box::new(rng))
}

#[cfg(not(feature = "std"))]
fn no_clock() -> u64 {
    0
}

#[cfg(not(feature = "std"))]
fn no_rng() -> Result<Box<dyn RandomSource + Send>> {
    Err(Error::new(
        ErrorKind::InvalidConfig,
        "no_std build: set Config::rng",
    ))
}

/// How the peer's identity is checked. There is no "accept anything".
#[derive(Clone, Debug)]
pub enum PeerVerification {
    /// Build a path to one of these trust anchors (RFC 5280).
    Roots(RootStore),
    /// Accept exactly these public keys: SHA-256 of the end-entity
    /// `SubjectPublicKeyInfo`. The certificate's validity and names are still
    /// checked unless `check_names` is false.
    PinnedSpki {
        /// SHA-256 digests of accepted `SubjectPublicKeyInfo`s.
        sha256: Vec<[u8; 32]>,
        /// Whether to check the certificate covers the server name.
        check_names: bool,
    },
}

impl PeerVerification {
    /// Pin a single `SubjectPublicKeyInfo`. Refused once IronCrypto is in
    /// its error state, since the pin is the key's SHA-256 hash.
    pub fn pin_spki(spki_der: &[u8]) -> Result<Self> {
        let d = HashAlg::Sha256.digest(spki_der)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(d.as_bytes());
        Ok(Self::PinnedSpki {
            sha256: alloc::vec![h],
            check_names: false,
        })
    }

    /// Stable identifier for reports.
    pub fn id(&self) -> &'static str {
        match self {
            Self::Roots(_) => "verification:pkix",
            Self::PinnedSpki { .. } => "verification:pinned-spki",
        }
    }
}

/// A certificate chain and the key for its end-entity certificate.
#[derive(Clone)]
pub struct Identity {
    /// DER certificates, end-entity first.
    pub chain: Vec<Vec<u8>>,
    /// The end-entity private key.
    pub key: Arc<SigningKey>,
    /// A DER OCSP response for the end-entity certificate, stapled when the
    /// client asks for status. The operator keeps it fresh; see
    /// [`crate::x509::ocsp::build_response`] for a private CA.
    pub ocsp: Option<Arc<Vec<u8>>>,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Identity({} certs, {:?})", self.chain.len(), self.key)
    }
}

impl Identity {
    /// Pair a chain with its key, checking that they belong together.
    pub fn new(chain: Vec<Vec<u8>>, key: SigningKey) -> Result<Self> {
        let leaf = chain.first().ok_or(Error::new(
            ErrorKind::InvalidConfig,
            "empty certificate chain",
        ))?;
        let cert = crate::x509::Certificate::parse(leaf).map_err(|_| {
            Error::new(
                ErrorKind::InvalidConfig,
                "end-entity certificate does not parse",
            )
        })?;
        if cert.spki_der() != key.spki() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "private key does not match the certificate",
            ));
        }
        Ok(Self {
            chain,
            key: Arc::new(key),
            ocsp: None,
        })
    }

    /// Staple `response` (DER OCSP) to this identity's certificate.
    pub fn with_ocsp(mut self, response: Vec<u8>) -> Self {
        self.ocsp = Some(Arc::new(response));
        self
    }
}

/// What a client does about certificate revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Revocation {
    /// Do not ask for or check revocation status.
    Off,
    /// Ask for an OCSP staple; if one arrives it must be valid and good.
    /// A server that staples nothing is accepted. The default.
    IfStapled,
    /// Require a valid staple saying the certificate is good.
    RequireStaple,
}

impl Revocation {
    /// Stable identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Off => "revocation-policy:off",
            Self::IfStapled => "revocation-policy:if-stapled",
            Self::RequireStaple => "revocation-policy:require-staple",
        }
    }
}

/// An external pre-shared key (RFC 8446 §2.2, RFC 9257): an identity and a
/// secret provisioned out of band, bound to one hash.
///
/// Use each key between exactly two parties, **and in one direction only**:
/// a node that holds the same key as both a client and a server will accept
/// its own ClientHello reflected back to it (the "Selfie" attack, RFC 9257
/// §4.1). Provision one key for A-to-B and another for B-to-A, or use
/// certificates. Identities travel in the clear, so make them unguessable.
#[derive(Clone)]
pub struct ExternalPsk {
    /// The identity sent to the server.
    pub identity: Vec<u8>,
    key: crate::crypto::SecretVec,
    /// The hash the key is bound to; only suites using it can use the key.
    pub hash: HashAlg,
}

impl core::fmt::Debug for ExternalPsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ExternalPsk({} byte identity, {:?})",
            self.identity.len(),
            self.hash
        )
    }
}

/// Smallest external PSK accepted: 256 bits, so it keeps 128-bit strength
/// against a quantum search. `REQ-EPSK-003`.
pub const MIN_EXTERNAL_PSK_LEN: usize = 32;

impl ExternalPsk {
    /// A key of 32 to 64 bytes for `identity` (1 to 1024 bytes).
    pub fn new(identity: &[u8], key: &[u8], hash: HashAlg) -> Result<Self> {
        if identity.is_empty() || identity.len() > 1024 {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "PSK identity must be 1..=1024 bytes",
            ));
        }
        if key.len() < MIN_EXTERNAL_PSK_LEN || key.len() > crate::crypto::MAX_HASH_LEN {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "external PSK must be 32..=64 bytes of key material",
            ));
        }
        Ok(Self {
            identity: identity.to_vec(),
            key: crate::crypto::SecretVec::new(key.to_vec()),
            hash,
        })
    }

    /// The key.
    pub fn key(&self) -> &[u8] {
        self.key.get()
    }
}

/// When a server accepts 0-RTT data (RFC 8446 §8).
#[derive(Clone, Debug)]
pub struct EarlyDataPolicy {
    /// Most early bytes per connection (advertised in tickets).
    pub max_early_data: u32,
    /// Records ClientHellos that carried early data; a repeat is refused.
    pub replay: Arc<dyn crate::resumption::ReplayGuard>,
    /// How far the client's ticket age may differ from the server's view,
    /// in milliseconds.
    pub max_skew_ms: u32,
}

impl EarlyDataPolicy {
    /// Accept up to `max_early_data` bytes, with an in-memory replay guard and
    /// a 10-second freshness window.
    #[cfg(feature = "std")]
    pub fn new(max_early_data: u32) -> Self {
        Self {
            max_early_data,
            replay: Arc::new(crate::resumption::MemoryReplayGuard::default()),
            max_skew_ms: 10_000,
        }
    }
}

/// What is asked of the certificate policies on a peer's path: the inputs
/// of RFC 5280 section 6.1.1, which IronPKI evaluates. `REQ-CFG-010`.
///
/// The default asks nothing: any policy is acceptable and none is required,
/// so a peer is refused on policy grounds only where a CA on its own path
/// requires a policy and none is valid.
///
/// A policy is named by the contents of its OBJECT IDENTIFIER, without tag
/// or length: `[0x2a, 0x03, 0x04]` is 1.2.3.4. Under a policy mapping the
/// policy to name is the one the trust anchor's side knows, not the one
/// the peer's own certificate lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificatePolicies {
    /// The policies accepted, at most [`crate::x509::MAX_ACCEPTABLE`].
    /// Empty: any policy. Naming policies requires none by itself; see
    /// [`CertificatePolicies::require`].
    pub acceptable: Vec<Vec<u8>>,
    /// Require a valid policy from the start of the peer's path.
    pub require_explicit: bool,
    /// Allow no policy mapping anywhere on the peer's path.
    pub inhibit_mapping: bool,
    /// Give anyPolicy no meaning anywhere on the peer's path.
    pub inhibit_any: bool,
}

impl CertificatePolicies {
    /// Accept only a peer for whose path one of `acceptable` is valid.
    pub fn require(acceptable: &[&[u8]]) -> Self {
        Self {
            acceptable: acceptable.iter().map(|p| p.to_vec()).collect(),
            require_explicit: true,
            ..Self::default()
        }
    }

    /// These inputs as IronPKI takes them, borrowing the names through
    /// `names` so that no engine allocates to pass them.
    pub(crate) fn options<'s>(
        &'s self,
        names: &'s mut [&'s [u8]; crate::x509::MAX_ACCEPTABLE],
    ) -> Result<crate::x509::PolicyOptions<'s>> {
        if self.acceptable.len() > names.len() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "too many acceptable certificate policies",
            ));
        }
        for (slot, policy) in names.iter_mut().zip(&self.acceptable) {
            *slot = policy;
        }
        let names: &'s [&'s [u8]] = names;
        let mut options = crate::x509::PolicyOptions::any();
        options.acceptable = &names[..self.acceptable.len()];
        options.require_explicit = self.require_explicit;
        options.inhibit_mapping = self.inhibit_mapping;
        options.inhibit_any = self.inhibit_any;
        options.validate()?;
        Ok(options)
    }
}

/// Settings shared by both sides.
#[derive(Clone)]
pub struct Common {
    /// The profile these settings came from.
    pub profile: Profile,
    /// Suites, preference order.
    pub suites: Vec<CipherSuite>,
    /// Groups, preference order.
    pub groups: Vec<NamedGroup>,
    /// Schemes accepted from the peer.
    pub schemes: Vec<SignatureScheme>,
    /// ALPN protocols, preference order.
    pub alpn: Vec<Vec<u8>>,
    /// Fail the handshake if ALPN was offered and nothing matched.
    pub require_alpn: bool,
    /// Security properties the connection must have. If any does not hold
    /// when the handshake completes, it fails with `error:policy-violation`
    /// (the missing property's id is the error context) before any
    /// application data is sent or accepted. Empty by default. REQ-CONN-013.
    pub required_properties: Vec<crate::report::Property>,
    /// Report `event:peer-certificate-expiring` or
    /// `event:local-certificate-expiring` when a certificate in use expires
    /// within this many seconds (14 days by default; 0 never). The event's
    /// detail is the seconds left. REQ-RPT-004.
    pub expiry_warning: u64,
    /// Largest handshake message accepted, in bytes.
    pub max_handshake_message: usize,
    /// Most received application bytes held for the application to `recv`.
    /// A peer that sends more than the application reads fails the
    /// connection with `error:capacity-exceeded` rather than growing memory
    /// without bound. REQ-CONN-012.
    pub max_buffered_plaintext: usize,
    /// Records of zero padding appended to each protected record's inner
    /// plaintext, to blunt length analysis (0 disables).
    pub record_padding: usize,
    /// Largest protected record this endpoint accepts, as a TLSInnerPlaintext
    /// length (RFC 8449): content plus type byte plus padding, 64 to 16385.
    /// `None` does not send the extension. Constrained devices set it low so
    /// a peer cannot make them buffer 16 KiB records. Ignored under QUIC.
    pub record_size_limit: Option<u16>,
    /// CRLs to check the peer's certificate path against (RFC 5280 §5); a
    /// certificate listed by an authentic CRL is refused.
    pub crls: Option<Arc<crate::x509::crl::CrlStore>>,
    /// Refuse a peer unless every certificate on its path is shown good by a
    /// current CRL from its issuer.
    pub require_crl: bool,
    /// The certificate policies accepted on a peer's path. The default
    /// names none and requires none. They are not applied to a pinned peer,
    /// which has no path. `REQ-CFG-010`.
    pub certificate_policies: CertificatePolicies,
    /// Enforce the FIPS module gate.
    pub fips: bool,
    /// Current time.
    pub clock: Clock,
    /// Randomness.
    pub rng: RngFactory,
}

impl core::fmt::Debug for Common {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Common")
            .field("profile", &self.profile)
            .field("suites", &self.suites)
            .field("groups", &self.groups)
            .field("schemes", &self.schemes)
            .field("fips", &self.fips)
            .finish()
    }
}

impl Common {
    fn for_profile(profile: Profile) -> Result<Self> {
        if !profile.available() {
            // REQ-CFG-004.
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "profile unavailable in this build; do not substitute",
            ));
        }
        Ok(Self {
            profile,
            suites: profile.suites().to_vec(),
            groups: profile.groups().to_vec(),
            schemes: profile.schemes().to_vec(),
            alpn: Vec::new(),
            require_alpn: false,
            required_properties: Vec::new(),
            expiry_warning: 14 * 86_400,
            max_handshake_message: 128 * 1024,
            max_buffered_plaintext: 1024 * 1024,
            record_padding: 0,
            record_size_limit: None,
            crls: None,
            require_crl: false,
            certificate_policies: CertificatePolicies::default(),
            fips: profile.requires_fips(),
            #[cfg(feature = "std")]
            clock: system_clock,
            #[cfg(not(feature = "std"))]
            clock: no_clock,
            #[cfg(feature = "std")]
            rng: os_rng,
            #[cfg(not(feature = "std"))]
            rng: no_rng,
        })
    }

    /// Check the configuration can produce a handshake, and pass the FIPS gate
    /// when required. `REQ-CFG-002`, `REQ-CFG-003`, `REQ-CFG-011`.
    pub fn validate(&self) -> Result<()> {
        if self.suites.is_empty() || self.groups.is_empty() || self.schemes.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "no suites, groups or schemes",
            ));
        }
        if self.suites.iter().any(|s| suite_params(*s).is_none()) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "a configured suite is not implemented",
            ));
        }
        if self.groups.iter().any(|g| !kx::is_implemented(*g)) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "a configured group is not implemented",
            ));
        }
        if self.profile == Profile::PostQuantumHybrid
            && self
                .groups
                .iter()
                .any(|g| !self.profile.groups().contains(g))
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "the post-quantum hybrid profile requires an RFC 10024 group",
            ));
        }
        // REQ-CFG-012: a CNSA profile is exclusive. Narrowing is allowed;
        // anything outside the profile's lists is refused here, so it can be
        // neither offered, negotiated nor accepted on a peer's chain.
        if self.profile.is_cnsa()
            && (self
                .suites
                .iter()
                .any(|s| !self.profile.suites().contains(s))
                || self
                    .groups
                    .iter()
                    .any(|g| !self.profile.groups().contains(g))
                || self
                    .schemes
                    .iter()
                    .any(|s| !self.profile.schemes().contains(s)))
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "a CNSA profile is exclusive: every suite, group and scheme must be one of the profile's own",
            ));
        }
        if self.schemes.iter().any(|s| !VERIFY_SCHEMES.contains(s)) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "a configured scheme is not implemented",
            ));
        }
        if !self.schemes.iter().any(|s| s.allowed_in_handshake()) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "no scheme may sign a TLS 1.3 handshake",
            ));
        }
        // REQ-CFG-010: policy inputs that could not be evaluated are refused
        // here, not at the first handshake.
        self.certificate_policies
            .options(&mut [&[][..]; crate::x509::MAX_ACCEPTABLE])?;
        if self.alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "ALPN names must be 1..=255 bytes",
            ));
        }
        if let Some(l) = self.record_size_limit {
            if !(crate::msgs::MIN_RECORD_SIZE_LIMIT..=crate::msgs::MAX_RECORD_SIZE_LIMIT)
                .contains(&l)
            {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "record_size_limit must be 64..=16385",
                ));
            }
        }
        if self.fips {
            crate::policy::fips_gate(self)?;
        }
        Ok(())
    }

    /// Randomness for one connection.
    pub fn new_rng(&self) -> Result<Box<dyn RandomSource + Send>> {
        (self.rng)()
    }
}

#[cfg(feature = "std")]
fn default_ticket_store(profile: Profile) -> Option<Arc<dyn crate::resumption::TicketStore>> {
    // DAL-A keeps the handshake to one path: no resumption.
    (profile != Profile::DalA).then(|| {
        Arc::new(crate::resumption::MemoryTicketStore::default())
            as Arc<dyn crate::resumption::TicketStore>
    })
}

#[cfg(not(feature = "std"))]
fn default_ticket_store(_: Profile) -> Option<Arc<dyn crate::resumption::TicketStore>> {
    None
}

/// Client configuration.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// Shared settings.
    pub common: Common,
    /// How the server is verified.
    pub verification: PeerVerification,
    /// Client certificate, sent if the server asks.
    pub identity: Option<Identity>,
    /// Send SNI.
    pub send_sni: bool,
    /// Key shares in the first flight.
    pub initial_key_shares: usize,
    /// Certificate revocation checking (OCSP stapling).
    pub revocation: Revocation,
    /// Offer to authenticate with `identity` after the handshake, when the
    /// server asks (RFC 8446 §4.6.2). Not available over QUIC.
    pub post_handshake_auth: bool,
    /// Authenticate with an external PSK instead of certificates. With no
    /// trust anchors, a server that does not accept it is refused.
    pub external_psk: Option<ExternalPsk>,
    /// Permit 0-RTT data given to `Connection::client_with_early_data`.
    /// Off by default: early data is replayable and not forward-secret.
    pub early_data: bool,
    /// An `ECHConfigList` for the server (from its DNS HTTPS record). When
    /// set, the real server name is sent only encrypted; if no configuration
    /// in the list is usable the connection fails rather than expose it.
    pub ech_configs: Option<Vec<u8>>,
    /// Without `ech_configs`, send a GREASE `encrypted_client_hello`
    /// extension (RFC 9849 §6.2), so that connections which do use ECH do not
    /// stand out. On by default, except under the CNSA profiles, where it is
    /// off and cannot be turned on. REQ-ECH-011, REQ-CFG-012.
    pub ech_grease: bool,
    /// Where session tickets are kept, keyed by server name; `None` disables
    /// resumption. Shared by every connection made with this configuration.
    pub tickets: Option<Arc<dyn crate::resumption::TicketStore>>,
}

impl ClientConfig {
    /// A configuration for `profile`, verifying against `roots`.
    pub fn new(profile: Profile, roots: RootStore) -> Result<Self> {
        let mut common = Common::for_profile(profile)?;
        // D5a: the default client's classical last resort, after the hybrids.
        common
            .groups
            .extend_from_slice(profile.client_fallback_groups());
        Ok(Self {
            common,
            verification: PeerVerification::Roots(roots),
            identity: None,
            send_sni: true,
            initial_key_shares: profile.initial_key_shares(),
            revocation: Revocation::IfStapled,
            post_handshake_auth: false,
            external_psk: None,
            early_data: false,
            ech_configs: None,
            ech_grease: profile.sends_ech_grease(),
            tickets: default_ticket_store(profile),
        })
    }

    /// The configuration an intent calls for (`intent:agent-to-agent-mtls`,
    /// see `isl recommend`): the profile the ontology's selector chooses,
    /// the intent's ALPN, and the intent's needs as required properties
    /// (server authentication, and post-quantum key exchange, FIPS-approved
    /// algorithms and mutual authentication when the intent or `policy`
    /// asks), so a connection that falls short fails rather than proceeds.
    /// An intent that needs mutual authentication still needs
    /// [`with_identity`](Self::with_identity); until then the configuration
    /// does not validate. Never substitutes a weaker profile. REQ-CFG-005.
    pub fn for_intent(intent: &str, policy: &IntentPolicy, roots: RootStore) -> Result<Self> {
        let plan = plan_intent(intent, policy)?;
        let mut config = Self::new(plan.profile, roots)?;
        config.common.alpn = plan.alpn.clone();
        config.common.required_properties = plan.required(true);
        Ok(config)
    }

    /// The safe defaults this configuration gives up, in a fixed order.
    /// REQ-CFG-006.
    pub fn relaxations(&self) -> Vec<Relaxation> {
        let mut out = Vec::new();
        if self.revocation == Revocation::Off {
            out.push(Relaxation::RevocationOff);
        }
        if self.early_data {
            out.push(Relaxation::EarlyData);
        }
        // Off is the profile's own setting under a CNSA profile, not a
        // relaxation of it.
        if self.ech_configs.is_none() && !self.ech_grease && self.common.profile.sends_ech_grease()
        {
            out.push(Relaxation::NoEchGrease);
        }
        out
    }

    /// Whether there is nothing but an external PSK to authenticate the server.
    pub(crate) fn verification_is_empty(&self) -> bool {
        matches!(&self.verification, PeerVerification::Roots(r) if r.is_empty())
    }

    /// A configuration that authenticates with an external PSK only.
    pub fn external_psk(profile: Profile, psk: ExternalPsk) -> Result<Self> {
        let mut c = Self::new(profile, RootStore::new())?;
        c.external_psk = Some(psk);
        Ok(c)
    }

    /// A configuration that accepts exactly one server public key.
    pub fn pinned(profile: Profile, spki_der: &[u8]) -> Result<Self> {
        let mut c = Self::new(profile, RootStore::new())?;
        c.verification = PeerVerification::pin_spki(spki_der)?;
        Ok(c)
    }

    /// Set ALPN protocols.
    pub fn with_alpn(mut self, protocols: &[&[u8]]) -> Self {
        self.common.alpn = protocols.iter().map(|p| p.to_vec()).collect();
        self
    }

    /// Present `identity` if the server requests a certificate.
    pub fn with_identity(mut self, identity: Identity) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Require these security properties of every connection; see
    /// [`Common::required_properties`].
    pub fn require(mut self, properties: &[crate::report::Property]) -> Self {
        self.common.required_properties = properties.to_vec();
        self
    }

    /// Check the configuration. The hybrid profile refuses 0-RTT. REQ-CFG-011.
    pub fn validate(&self) -> Result<()> {
        self.common.validate()?;
        // REQ-APPR-003: refused here, not when the first connection starts.
        if cfg!(ic_approved_only) && self.ech_configs.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "ECH needs HPKE over X25519, which this build, compiled with --cfg ic_approved_only, leaves out; refusing rather than send the server name in the clear",
            ));
        }
        // REQ-CFG-007.
        if self.common.profile.is_cnsa() {
            if self.early_data {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "the CNSA profiles forbid early data",
                ));
            }
            if self.external_psk.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "the CNSA profiles require certificate authentication, not an external PSK alone",
                ));
            }
            // REQ-CFG-012: GREASE would offer HPKE over X25519 too.
            if self.ech_grease {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "GREASE ECH offers HPKE over X25519, which a CNSA profile excludes",
                ));
            }
            // REQ-CFG-012: ECH's HPKE runs over X25519, outside the profile.
            if self.ech_configs.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "ECH uses HPKE over X25519, which a CNSA profile excludes",
                ));
            }
        }
        if self.common.profile == Profile::PostQuantumHybrid && self.early_data {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "the post-quantum hybrid profile forbids early data",
            ));
        }
        // REQ-CONN-013: requirements that cannot be checked in time, or met.
        if !self.common.required_properties.is_empty() && self.early_data {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "required properties cannot be checked before 0-RTT data is sent",
            ));
        }
        if self.identity.is_none()
            && self
                .common
                .required_properties
                .contains(&crate::report::Property::MutualAuthentication)
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "mutual authentication is required but the client has no identity",
            ));
        }
        if self.common.profile.requires_mutual_auth() && self.identity.is_none() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "profile requires a client identity",
            ));
        }
        if let PeerVerification::Roots(r) = &self.verification {
            if r.is_empty() && self.external_psk.is_none() {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "no trust anchors: add roots or pin the server key",
                ));
            }
        }
        if let Some(psk) = &self.external_psk {
            if self.ech_configs.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "ECH and an external PSK cannot be combined in this build",
                ));
            }
            let usable = self
                .common
                .suites
                .iter()
                .any(|s| suite_params(*s).map(|(_, h)| h) == Some(psk.hash));
            if !usable {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "no configured suite uses the external PSK's hash",
                ));
            }
        }
        Ok(())
    }
}

/// When the server asks for a client certificate.
#[derive(Clone, Debug)]
pub enum ClientAuth {
    /// Never.
    None,
    /// Ask; accept a client that sends none.
    Optional(PeerVerification),
    /// Ask; refuse a client that sends none.
    Required(PeerVerification),
    /// Do not ask during the handshake; verify with this when the application
    /// calls `Connection::request_client_auth` later (step-up
    /// authentication, RFC 8446 §4.6.2).
    OnDemand(PeerVerification),
}

/// Server configuration.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Shared settings.
    pub common: Common,
    /// Certificates to present, chosen by SNI. A client that sends no SNI
    /// gets the first.
    pub identities: Vec<Identity>,
    /// Whether a client whose SNI names no identity gets the first one
    /// anyway. `false` (the default) refuses it with `unrecognized_name`, so
    /// a server never vouches for a name it was not asked to serve.
    /// REQ-NEG-002.
    pub sni_fallback: bool,
    /// Refuse an external-PSK ClientHello that this process itself sent
    /// (the "Selfie" reflection, RFC 9257 §4.1). On by default; turn it off
    /// only for a client and server in one process that are meant to talk
    /// to each other with the same key. Needs `std`. REQ-EPSK-005.
    pub selfie_guard: bool,
    /// Client authentication.
    pub client_auth: ClientAuth,
    /// Prefer the server's suite order over the client's.
    pub prefer_server_order: bool,
    /// Send a cookie in HelloRetryRequest (stateless-retry preparation).
    pub retry_cookie: bool,
    /// 0-RTT acceptance; `None` (the default) rejects all early data.
    pub early_data: Option<EarlyDataPolicy>,
    /// External PSKs clients may authenticate with, by identity.
    pub external_psks: Vec<ExternalPsk>,
    /// ECH keys; clients that encrypt to them have their real ClientHello
    /// decrypted, others get `retry_configs`.
    pub ech: Option<Arc<crate::ech::EchServer>>,
    /// Ticket keys; `None` disables resumption.
    pub tickets: Option<Arc<crate::resumption::TicketKeys>>,
    /// Tickets issued after each handshake.
    pub tickets_per_handshake: u8,
    /// Ticket lifetime in seconds (at most seven days).
    pub ticket_lifetime: u32,
}

impl ServerConfig {
    /// A configuration for `profile` presenting `identity`.
    pub fn new(profile: Profile, identity: Identity) -> Result<Self> {
        let common = Common::for_profile(profile)?;
        // DAL-A keeps the handshake to one path: no resumption. Without a
        // random source (no_std, none configured yet) tickets start disabled.
        let tickets = if profile == Profile::DalA {
            None
        } else {
            common
                .new_rng()
                .ok()
                .and_then(|mut rng| crate::resumption::TicketKeys::generate(&mut *rng).ok())
                .map(Arc::new)
        };
        Ok(Self {
            common,
            tickets,
            early_data: None,
            external_psks: Vec::new(),
            ech: None,
            tickets_per_handshake: 1,
            ticket_lifetime: 86_400,
            identities: alloc::vec![identity],
            sni_fallback: false,
            selfie_guard: true,
            client_auth: ClientAuth::None,
            prefer_server_order: true,
            retry_cookie: false,
        })
    }

    /// The configuration an intent calls for, presenting `identity`: as
    /// [`ClientConfig::for_intent`]. An intent that needs mutual
    /// authentication still needs [`with_client_auth`](Self::with_client_auth)
    /// with `ClientAuth::Required`; until then the configuration does not
    /// validate. REQ-CFG-005.
    pub fn for_intent(intent: &str, policy: &IntentPolicy, identity: Identity) -> Result<Self> {
        let plan = plan_intent(intent, policy)?;
        let mut config = Self::new(plan.profile, identity)?;
        config.common.alpn = plan.alpn.clone();
        config.common.required_properties = plan.required(false);
        Ok(config)
    }

    /// Set ALPN protocols, in server preference order.
    pub fn with_alpn(mut self, protocols: &[&[u8]]) -> Self {
        self.common.alpn = protocols.iter().map(|p| p.to_vec()).collect();
        self
    }

    /// A server that authenticates only with external PSKs: no certificate.
    pub fn external_psk_only(profile: Profile, psks: Vec<ExternalPsk>) -> Result<Self> {
        let common = Common::for_profile(profile)?;
        Ok(Self {
            common,
            identities: Vec::new(),
            sni_fallback: false,
            selfie_guard: true,
            client_auth: ClientAuth::None,
            prefer_server_order: true,
            retry_cookie: false,
            tickets: None,
            early_data: None,
            external_psks: psks,
            ech: None,
            tickets_per_handshake: 0,
            ticket_lifetime: 0,
        })
    }

    /// Require clients to authenticate.
    pub fn with_client_auth(mut self, auth: ClientAuth) -> Self {
        self.client_auth = auth;
        self
    }

    /// Require these security properties of every connection; see
    /// [`Common::required_properties`].
    pub fn require(mut self, properties: &[crate::report::Property]) -> Self {
        self.common.required_properties = properties.to_vec();
        self
    }

    /// The safe defaults this configuration gives up, in a fixed order.
    /// The Selfie guard counts only when there are external PSKs for it to
    /// guard. REQ-CFG-006.
    pub fn relaxations(&self) -> Vec<Relaxation> {
        let mut out = Vec::new();
        if self.early_data.is_some() {
            out.push(Relaxation::EarlyData);
        }
        if self.sni_fallback {
            out.push(Relaxation::SniFallback);
        }
        if !self.selfie_guard && !self.external_psks.is_empty() {
            out.push(Relaxation::SelfieGuardOff);
        }
        out
    }

    /// Check the configuration. The hybrid profile refuses 0-RTT. REQ-CFG-011.
    pub fn validate(&self) -> Result<()> {
        self.common.validate()?;
        if self.identities.is_empty() && self.external_psks.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "server has neither a certificate nor an external PSK",
            ));
        }
        // REQ-CFG-007.
        if self.common.profile.is_cnsa() {
            if self.early_data.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "the CNSA profiles forbid early data",
                ));
            }
            if !self.external_psks.is_empty() {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "the CNSA profiles require certificate authentication, not an external PSK alone",
                ));
            }
            // REQ-CFG-012: ECH's HPKE runs over X25519, outside the profile.
            if self.ech.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "ECH uses HPKE over X25519, which a CNSA profile excludes",
                ));
            }
        }
        if self.common.profile == Profile::PostQuantumHybrid && self.early_data.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "the post-quantum hybrid profile forbids early data",
            ));
        }
        // REQ-CONN-013: requirements that cannot be checked in time, or met
        // during the handshake. On-demand authentication happens after it:
        // check the report once `request_client_auth` completes instead.
        if !self.common.required_properties.is_empty() && self.early_data.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "required properties cannot be checked before 0-RTT data is accepted",
            ));
        }
        if self
            .common
            .required_properties
            .contains(&crate::report::Property::MutualAuthentication)
            && !matches!(self.client_auth, ClientAuth::Required(_))
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "mutual authentication is required but client authentication is not",
            ));
        }
        for id in &self.identities {
            if id
                .key
                .choose_scheme(&self.common.schemes, &self.common.schemes)
                .is_none()
            {
                return Err(Error::new(
                    ErrorKind::InvalidConfig,
                    "a server key cannot sign with any scheme the profile allows",
                ));
            }
        }
        // REQ-EPSK-006: a required client certificate is never waived for an
        // external PSK, so a PSK-only server cannot require one.
        if self.identities.is_empty() && matches!(self.client_auth, ClientAuth::Required(_)) {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "a server that requires client certificates needs a certificate of its own",
            ));
        }
        if self.common.profile.requires_mutual_auth()
            && !matches!(self.client_auth, ClientAuth::Required(_))
        {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "profile requires mandatory client authentication",
            ));
        }
        Ok(())
    }
}

/// The suites this build implements, for capability reports.
pub fn implemented_suites() -> &'static [CipherSuite] {
    IMPLEMENTED_SUITES
}

/// Human-readable name for a server identity, for logs.
pub fn describe_identity(id: &Identity) -> String {
    let mut s = String::from(id.key.kind_id());
    s.push_str(" chain of ");
    s.push_str(match id.chain.len() {
        1 => "1",
        2 => "2",
        3 => "3",
        _ => "4+",
    });
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `REQ-EPSK-003`: an external PSK identity is 1 to 1024 bytes; one byte
    /// over the bound is invalid_config, and the bound itself is accepted.
    #[test]
    fn an_external_psk_identity_over_1024_bytes_is_refused() {
        let key = [9u8; MIN_EXTERNAL_PSK_LEN];
        assert_eq!(
            ExternalPsk::new(&[1; 1025], &key, HashAlg::Sha256)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidConfig
        );
        let psk = ExternalPsk::new(&[1; 1024], &key, HashAlg::Sha256).unwrap();
        assert_eq!(psk.identity.len(), 1024);
    }
}
