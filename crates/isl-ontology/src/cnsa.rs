//! Where each algorithm stands against the appendix tables of NSA CSA
//! PP-26-4956, "Immediate Actions to Push Toward Post-Quantum" (December
//! 2026, Ver 1.0): Table I (CNSA 2.0) and Table II (CNSA 1.0).
//!
//! This is what `isl probe` flags a session against and what
//! `isl inventory` records per algorithm: the building blocks of the CSA's
//! action 1 (inventory) and action 6 (live detection of residual weak
//! cryptography). It classifies identifiers this ontology names; it is not
//! an assessment of a deployment, and "listed" is not "validated".
//!
//! The classification follows the tables, not the prose: Table II lists
//! P-384 alone for ECDH and ECDSA, so P-521 is `not-listed` here although
//! action 1's example list of unapproved algorithms does not name it. RSA
//! is listed in Table II with a minimum 3072-bit modulus, which a signature
//! scheme identifier does not fix, so RSA schemes with SHA-384 are
//! `cnsa-1-if-rsa-3072`.
//!
//! Separately from the tables, the owner's rule `no-lattice-alone` refuses
//! ML-KEM or ML-DSA on its own; [`lattice_alone`] says which identifiers are
//! that. `profile:cnsa-2` (the national-security profile) is what a session
//! is flagged against: [`in_profile`].

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::profiles;

/// The CSA's citation, for reports.
pub const SOURCE: &str = "NSA CSA PP-26-4956, \"Immediate Actions to Push Toward Post-Quantum\", December 2026, Ver 1.0, appendix Tables I and II";

/// The profile sessions and inventories are flagged against.
pub const PROFILE: &str = "profile:cnsa-2";

/// Where an algorithm stands against the CSA's appendix tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// Every component is in Table I (CNSA 2.0).
    Cnsa2,
    /// An RFC 10024 hybrid whose components are all listed: ML-KEM-1024
    /// (Table I) with P-384 ECDH (Table II).
    Cnsa2Hybrid,
    /// In Table II (CNSA 1.0) and not Table I: the CSA's interim for
    /// systems that cannot yet move.
    Cnsa1,
    /// In Table II only with an RSA modulus of at least 3072 bits, which the
    /// identifier does not fix.
    Cnsa1IfRsa3072,
    /// In neither table.
    NotListed,
}

impl Status {
    /// Stable identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Cnsa2 => "cnsa-2",
            Self::Cnsa2Hybrid => "cnsa-2-hybrid",
            Self::Cnsa1 => "cnsa-1",
            Self::Cnsa1IfRsa3072 => "cnsa-1-if-rsa-3072",
            Self::NotListed => "not-listed",
        }
    }

    /// Whether every component is listed in one of the tables.
    pub const fn listed(self) -> bool {
        !matches!(self, Self::NotListed)
    }
}

/// The standing of a suite, group, signature scheme or key (`key:` ids as
/// session reports write them). Unknown identifiers are `not-listed`.
pub fn status(id: &str) -> Status {
    match id {
        // AES-256 and SHA-384 are in both tables.
        "suite:tls-aes-256-gcm-sha384" => Status::Cnsa2,
        "group:secp384r1mlkem1024" => Status::Cnsa2Hybrid,
        "group:mlkem1024" | "sigscheme:mldsa87" | "key:ml-dsa-87" => Status::Cnsa2,
        "group:secp384r1" | "sigscheme:ecdsa-secp384r1-sha384" | "key:ecdsa-p384" => Status::Cnsa1,
        "sigscheme:rsa-pss-rsae-sha384" | "sigscheme:rsa-pkcs1-sha384" | "key:rsa" => {
            Status::Cnsa1IfRsa3072
        }
        _ => Status::NotListed,
    }
}

/// Whether the identifier is ML-KEM or ML-DSA on its own, which the rule
/// `no-lattice-alone` refuses whatever the tables say.
pub fn lattice_alone(id: &str) -> bool {
    id.starts_with("group:mlkem")
        || id.starts_with("sigscheme:mldsa")
        || id.starts_with("key:ml-dsa")
}

/// Whether the national-security profile allows the identifier: one of its
/// suites, groups or signature schemes, or a key it accepts on a chain.
pub fn in_profile(id: &str) -> bool {
    profiles::CNSA2_SUITES.contains(&id)
        || profiles::CNSA2_GROUPS.contains(&id)
        || profiles::CNSA2_SIGSCHEMES.contains(&id)
        || id == "key:ecdsa-p384"
}

/// The group of the CNSA 2.0 hybrid, the first choice of `profile:default`
/// and the only group of `profile:cnsa-2`.
pub const HYBRID_GROUP: &str = "group:secp384r1mlkem1024";

/// Where one session stands against CNSA 2.0: [`diagnose`]'s answer. Text for
/// a report or a log, never an input to a protocol message (owner decision
/// D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Every element checked was a CNSA 2.0 one.
    pub reached: bool,
    /// The key exchange is post-quantum (a hybrid). False for a classical-only
    /// group: the session is NOT QUANTUM-SAFE (owner amendment D5a).
    pub quantum_safe: bool,
    /// Why not, one sentence each; empty when `reached`.
    pub reasons: Vec<String>,
    /// The classical peer signature schemes and keys that were accepted.
    pub classical_acceptances: Vec<String>,
    /// What the peer can do, one sentence each.
    pub recommendations: Vec<String>,
}

/// Whether a signature scheme or key id is classical (not lattice) and not
/// the ECDSA P-384 the profile allows.
fn classical_outside_profile(id: &str) -> bool {
    id.starts_with("sigscheme:ecdsa") && id != "sigscheme:ecdsa-secp384r1-sha384"
        || id.starts_with("sigscheme:ed")
        || id.starts_with("sigscheme:rsa")
        || matches!(
            id,
            "key:ecdsa-p256" | "key:ecdsa-p521" | "key:ed25519" | "key:ed448" | "key:rsa"
        )
}

/// Diagnose a session under `profile:default` (or any other session you want
/// held to the CNSA-first choice): what was negotiated, why CNSA 2.0 was not
/// reached, which classical peer signatures were accepted, and what the peer
/// can do about it. `group` is the negotiated key-exchange group; the others
/// are what the session reports, `None` when not known. The peer's chain
/// above its leaf key is not judged here.
pub fn diagnose(
    group: &str,
    suite: Option<&str>,
    peer_scheme: Option<&str>,
    peer_key: Option<&str>,
) -> Diagnostic {
    let mut reasons = Vec::new();
    let mut classical: Vec<String> = Vec::new();
    let mut recs = Vec::new();
    if group != HYBRID_GROUP {
        let how = if group.contains("mlkem") {
            "a post-quantum hybrid, but not the CNSA 2.0 one"
        } else {
            "classical only: NOT QUANTUM-SAFE, recorded traffic can be decrypted once a quantum computer exists"
        };
        reasons.push(format!(
            "key exchange is {group}: {how}; the peer did not offer or select SecP384r1MLKEM1024, the CNSA 2.0 hybrid that profile:default offers first"
        ));
        recs.push(
            "the peer can enable SecP384r1MLKEM1024 (RFC 10024), as IronSocketLayer does; IronSocketLayer, rustls with IronCrypto's ic-rustls provider, or OpenSSL 3.5 and later provide it"
                .to_string(),
        );
    }
    if let Some(suite) = suite.filter(|s| *s != "suite:tls-aes-256-gcm-sha384") {
        reasons.push(format!(
            "cipher suite is {suite}, not TLS_AES_256_GCM_SHA384, the CNSA 2.0 choice"
        ));
        recs.push("the peer can prefer TLS_AES_256_GCM_SHA384".to_string());
    }
    for (what, id) in [
        ("handshake signature", peer_scheme),
        ("certificate key", peer_key),
    ] {
        let Some(id) = id else { continue };
        if matches!(
            id,
            "sigscheme:ecdsa-secp384r1-sha384"
                | "sigscheme:mldsa87"
                | "key:ecdsa-p384"
                | "key:ml-dsa-87"
        ) {
            continue;
        }
        if classical_outside_profile(id) {
            classical.push(id.to_string());
        }
        reasons.push(format!(
            "the peer's {what} is {id}, not ECDSA P-384 or ML-DSA-87"
        ));
    }
    if !classical.is_empty() {
        recs.push(
            "the peer can use an ECDSA P-384 certificate chain, as IronSocketLayer does for its own keys; signatures are not open to harvest-now-decrypt-later, so a classical one is accepted for interoperability and listed here"
                .to_string(),
        );
    }
    Diagnostic {
        reached: reasons.is_empty(),
        quantum_safe: group.contains("mlkem"),
        reasons,
        classical_acceptances: classical,
        recommendations: recs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ImplStatus, Kind};

    /// Every algorithm the national-security profile allows is listed in a
    /// table and none is lattice-alone; the break check for the profile's
    /// lists is `tests/cnsa_exclusive.rs` in `ironsocketlayer`.
    #[test]
    fn the_profile_is_listed_and_never_lattice_alone() {
        for id in profiles::CNSA2_SUITES
            .iter()
            .chain(profiles::CNSA2_GROUPS)
            .chain(profiles::CNSA2_SIGSCHEMES)
        {
            assert!(status(id).listed(), "{id}");
            assert!(!lattice_alone(id), "{id}");
            assert!(in_profile(id), "{id}");
        }
    }

    /// The classification of every implemented negotiable element, so that a
    /// new one cannot arrive unclassified by accident: this list must change
    /// with it.
    #[test]
    fn every_implemented_algorithm_is_classified_as_the_tables_say() {
        let expected: &[(&str, Status)] = &[
            ("suite:tls-aes-128-gcm-sha256", Status::NotListed),
            ("suite:tls-aes-256-gcm-sha384", Status::Cnsa2),
            ("suite:tls-chacha20-poly1305-sha256", Status::NotListed),
            ("group:secp256r1", Status::NotListed),
            ("group:secp384r1", Status::Cnsa1),
            ("group:secp521r1", Status::NotListed),
            ("group:x25519", Status::NotListed),
            ("group:mlkem512", Status::NotListed),
            ("group:mlkem768", Status::NotListed),
            ("group:mlkem1024", Status::Cnsa2),
            ("group:secp256r1mlkem768", Status::NotListed),
            ("group:x25519mlkem768", Status::NotListed),
            ("group:secp384r1mlkem1024", Status::Cnsa2Hybrid),
            ("sigscheme:rsa-pkcs1-sha256", Status::NotListed),
            ("sigscheme:ecdsa-secp256r1-sha256", Status::NotListed),
            ("sigscheme:rsa-pkcs1-sha384", Status::Cnsa1IfRsa3072),
            ("sigscheme:ecdsa-secp384r1-sha384", Status::Cnsa1),
            ("sigscheme:rsa-pkcs1-sha512", Status::NotListed),
            ("sigscheme:ecdsa-secp521r1-sha512", Status::NotListed),
            ("sigscheme:rsa-pss-rsae-sha256", Status::NotListed),
            ("sigscheme:rsa-pss-rsae-sha384", Status::Cnsa1IfRsa3072),
            ("sigscheme:rsa-pss-rsae-sha512", Status::NotListed),
            ("sigscheme:ed25519", Status::NotListed),
            ("sigscheme:mldsa44", Status::NotListed),
            ("sigscheme:mldsa65", Status::NotListed),
            ("sigscheme:mldsa87", Status::Cnsa2),
        ];
        for e in crate::all().filter(|e| {
            matches!(
                e.kind,
                Kind::CipherSuite | Kind::NamedGroup | Kind::SignatureScheme
            ) && e.status == ImplStatus::Implemented
        }) {
            let want = expected
                .iter()
                .find(|(id, _)| *id == e.id)
                .unwrap_or_else(|| panic!("{} is implemented but not classified here", e.id));
            assert_eq!(status(e.id), want.1, "{}", e.id);
        }
        for (id, _) in expected {
            assert!(crate::get(id).is_some(), "{id} is not in the registry");
        }
        assert!(lattice_alone("group:mlkem1024") && lattice_alone("sigscheme:mldsa87"));
        assert!(!lattice_alone("group:secp384r1mlkem1024"));
    }
}
