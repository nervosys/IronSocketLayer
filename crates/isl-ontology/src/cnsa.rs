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
