//! `profile:default` is CNSA first, post-quantum fallback (owner decision D5,
//! 2026-12-03; NSA CSA PP-26-4956): SecP384r1MLKEM1024 first, X25519MLKEM768
//! second, never a classical-only group in a server; TLS_AES_256_GCM_SHA384 first,
//! ChaCha20-Poly1305 second, no AES-128; ECDSA P-384 for what we sign with.
//! Where a session lands short of CNSA 2.0 the session report says so (D6).
//! Owner amendment D5a: a *client* appends P-384, X25519 and P-256 as a last
//! resort, so it still reaches a server with no post-quantum hybrid; that
//! session is reported not quantum-safe. A server stays post-quantum only.
//!
//! Not in a build with `--cfg ic_approved_only`: the default names X25519 and
//! ChaCha20-Poly1305, which that build leaves out, so it is unavailable there.
#![cfg(not(ic_approved_only))]

mod common;

use std::sync::Arc;

use common::*;
use ironsocketlayer::config::Profile;
use ironsocketlayer::crypto::kx;
use ironsocketlayer::crypto::sign::KeyKind;
use ironsocketlayer::enums::{CipherSuite, NamedGroup, SignatureScheme};
use ironsocketlayer::msgs::ClientHello;
use ironsocketlayer::record;
use ironsocketlayer::report::Property;
use ironsocketlayer::Connection;

const CNSA_HYBRID: NamedGroup = NamedGroup::SecP384r1MlKem1024;
const FALLBACK_HYBRID: NamedGroup = NamedGroup::X25519MlKem768;

/// The default's first choices are the exclusive profile's, in the library
/// and in the ontology. If either profile moves, this fails.
#[test]
fn the_defaults_first_choices_are_the_cnsa_2_profiles() {
    let (d, c) = (Profile::Default, Profile::Cnsa2);
    assert_eq!(d.suites()[0], c.suites()[0]);
    assert_eq!(d.groups()[0], c.groups()[0]);
    assert_eq!(d.schemes()[0], c.schemes()[0]);
    assert_eq!(d.suites()[0], CipherSuite::TlsAes256GcmSha384);
    assert_eq!(d.groups()[0], CNSA_HYBRID);
    assert_eq!(d.groups(), &[CNSA_HYBRID, FALLBACK_HYBRID]);
    assert_eq!(
        d.client_fallback_groups(),
        &[
            NamedGroup::Secp384r1,
            NamedGroup::X25519,
            NamedGroup::Secp256r1
        ]
    );
    // Nothing else has a client fallback, the exclusive profile least of all.
    for p in Profile::ALL.iter().filter(|p| **p != Profile::Default) {
        assert!(p.client_fallback_groups().is_empty(), "{p:?}");
    }
    assert_eq!(
        d.suites(),
        &[
            CipherSuite::TlsAes256GcmSha384,
            CipherSuite::TlsChaCha20Poly1305Sha256
        ]
    );

    let dd = isl_ontology::profiles::get("profile:default").unwrap();
    let cc = isl_ontology::profiles::get("profile:cnsa-2").unwrap();
    assert_eq!(dd.suites[0], cc.suites[0]);
    assert_eq!(dd.groups[0], cc.groups[0]);
    assert_eq!(dd.sigschemes[0], cc.sigschemes[0]);
    // The library and the ontology agree on the whole lists, in order.
    assert_eq!(
        dd.groups,
        d.groups().iter().map(|g| g.id()).collect::<Vec<_>>()
    );
    assert_eq!(
        dd.suites,
        d.suites().iter().map(|s| s.id()).collect::<Vec<_>>()
    );
    assert_eq!(
        dd.sigschemes,
        d.schemes().iter().map(|s| s.id()).collect::<Vec<_>>()
    );
}

/// No classical-only group, no lattice group alone, and no AES-128, in the
/// default's own lists, which are the server's; the client's classical last
/// resort is a separate list (D5a), and the compatibility profile is where
/// the old behaviour is.
#[test]
fn the_default_has_no_classical_only_group_and_no_aes_128() {
    let d = Profile::Default;
    for g in d.groups() {
        assert!(kx::is_hybrid(*g), "{g:?} is not a post-quantum hybrid");
    }
    for g in d.groups() {
        assert!(
            !matches!(
                g,
                NamedGroup::X25519
                    | NamedGroup::Secp256r1
                    | NamedGroup::Secp384r1
                    | NamedGroup::Secp521r1
                    | NamedGroup::MlKem512
                    | NamedGroup::MlKem768
                    | NamedGroup::MlKem1024
            ),
            "{g:?}"
        );
    }
    assert!(!d.suites().contains(&CipherSuite::TlsAes128GcmSha256));
    // A server offers the hybrids and nothing else; a client the hybrids
    // first and then the classical last resort, never a lattice group alone
    // and never AES-128.
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");
    assert_eq!(pki.server_config(d).common.groups, d.groups());
    let client_groups = pki.client_config(d).common.groups;
    assert_eq!(client_groups[..2], *d.groups());
    assert_eq!(client_groups[2..], *d.client_fallback_groups());
    assert!(!client_groups.iter().any(|g| matches!(
        g,
        NamedGroup::MlKem512 | NamedGroup::MlKem768 | NamedGroup::MlKem1024
    )));
    let entry = isl_ontology::profiles::get("profile:default").unwrap();
    for id in entry.groups {
        assert!(
            id.contains("mlkem") && !id.starts_with("group:mlkem"),
            "{id}"
        );
    }
    assert!(!entry.suites.contains(&"suite:tls-aes-128-gcm-sha256"));

    // Our own signing: ECDSA P-384 first, then ML-DSA-87; what follows is
    // accepted from a peer (and reported when it is).
    assert_eq!(
        &d.schemes()[..2],
        &[
            SignatureScheme::EcdsaSecp384r1Sha384,
            SignatureScheme::MlDsa87
        ]
    );

    // The way back is explicit, named, and is the old behaviour.
    let compat = Profile::Compat;
    assert!(compat.groups().contains(&NamedGroup::X25519));
    assert!(compat.suites().contains(&CipherSuite::TlsAes128GcmSha256));
    assert_ne!(compat, d);
    assert_eq!(Profile::from_id("profile:compat"), Some(compat));
}

fn client_hello(config: ironsocketlayer::config::ClientConfig) -> ClientHello {
    let mut c = Connection::client(Arc::new(config), "default.test").unwrap();
    let mut flight = c.take_tls();
    let rec = record::take_record(&mut flight).unwrap().unwrap();
    ClientHello::decode(&rec.body[4..]).unwrap()
}

/// What the default client puts on the wire: the two hybrids, with a key
/// share for each so a peer with only the second costs no round trip, then
/// the classical last resort (P-384, X25519, P-256, with no share of their
/// own: a server that picks one sends a HelloRetryRequest); AES-256-GCM then
/// ChaCha20-Poly1305.
#[test]
fn the_default_client_offers_the_cnsa_hybrid_then_the_fallback() {
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");
    let ch = client_hello(pki.client_config(Profile::Default));
    assert_eq!(
        ch.groups,
        [
            CNSA_HYBRID,
            FALLBACK_HYBRID,
            NamedGroup::Secp384r1,
            NamedGroup::X25519,
            NamedGroup::Secp256r1
        ]
    );
    assert_eq!(
        ch.key_shares.iter().map(|(g, _)| *g).collect::<Vec<_>>(),
        [CNSA_HYBRID, FALLBACK_HYBRID]
    );
    assert_eq!(
        ch.suites,
        [
            CipherSuite::TlsAes256GcmSha384,
            CipherSuite::TlsChaCha20Poly1305Sha256
        ]
    );
    assert_eq!(ch.sig_algs[0], SignatureScheme::EcdsaSecp384r1Sha384);
    // The default keeps GREASE ECH: unchanged by D5.
    assert!(ch.ech.is_some());
}

/// The diagnostic, checked to be in the report's JSON too.
fn diagnostic(
    report: &ironsocketlayer::report::SessionReport,
) -> ironsocketlayer::report::CnsaDiagnostic {
    let d = report.cnsa_diagnostic().expect("a cnsaDiagnostic");
    let json = report.to_json();
    assert!(
        json.contains(&format!("\"cnsaDiagnostic\":{}", d.to_json())),
        "{json}"
    );
    d
}

/// A peer that offers the CNSA hybrid gets it, and the report says CNSA 2.0
/// was reached, with nothing to recommend.
#[test]
fn a_peer_with_the_cnsa_hybrid_reaches_it() {
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");
    let (c, s) = connect(
        Arc::new(pki.client_config(Profile::Default)),
        Arc::new(pki.server_config(Profile::Default)),
        "default.test",
    )
    .unwrap();
    for r in [c.report(), s.report()] {
        assert_eq!(r.group, Some(CNSA_HYBRID));
        assert_eq!(r.suite, Some(CipherSuite::TlsAes256GcmSha384));
        assert!(r.has(Property::PostQuantumKeyExchange));
    }
    let d = diagnostic(c.report());
    assert!(d.reached);
    assert!(d.reasons.is_empty());
    assert!(d.classical_acceptances.is_empty());
}

/// D6: a peer that offers only X25519MLKEM768 is accepted, as the fallback,
/// and the report says what was negotiated, why CNSA 2.0 was not reached,
/// and what the peer can do. Both directions.
#[test]
fn a_fallback_to_x25519mlkem768_is_reported_with_a_recommendation() {
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");

    // Our client, a peer server offering only the fallback.
    let mut sc = pki.server_config(Profile::Default);
    sc.common.groups = vec![FALLBACK_HYBRID];
    let (c, _) = connect(
        Arc::new(pki.client_config(Profile::Default)),
        Arc::new(sc),
        "default.test",
    )
    .unwrap();
    assert_eq!(c.report().group, Some(FALLBACK_HYBRID));
    assert!(
        !c.report().hello_retry,
        "the second key share saves a round trip"
    );
    assert!(c.report().has(Property::PostQuantumKeyExchange));
    let d = diagnostic(c.report());
    assert!(!d.reached);
    assert_eq!(d.negotiated_group, FALLBACK_HYBRID);
    let reasons = d.reasons.join(" | ");
    assert!(reasons.contains("group:x25519mlkem768"), "{reasons}");
    assert!(reasons.contains("did not offer or select SecP384r1MLKEM1024"));
    let rec = d.recommendations.join(" | ");
    assert!(
        rec.contains("the peer can enable SecP384r1MLKEM1024 (RFC 10024), as IronSocketLayer does"),
        "{rec}"
    );

    // Our server, a peer client offering only the fallback.
    let mut cc = pki.client_config(Profile::Default);
    cc.common.groups = vec![FALLBACK_HYBRID];
    let (_, s) = connect(
        Arc::new(cc),
        Arc::new(pki.server_config(Profile::Default)),
        "default.test",
    )
    .unwrap();
    assert_eq!(s.report().group, Some(FALLBACK_HYBRID));
    let d = diagnostic(s.report());
    assert!(!d.reached);
    assert!(d.recommendations.join(" ").contains("SecP384r1MLKEM1024"));
}

/// Every classical peer signature the default accepts is named in the
/// report: the handshake signature scheme and the certificate key.
#[test]
fn a_classical_peer_signature_is_reported_as_accepted() {
    let pki = Pki::with_kinds(KeyKind::EcdsaP256, KeyKind::EcdsaP256, "default.test");
    let (c, _) = connect(
        Arc::new(pki.client_config(Profile::Default)),
        Arc::new(pki.server_config(Profile::Default)),
        "default.test",
    )
    .unwrap();
    assert_eq!(c.report().group, Some(CNSA_HYBRID));
    assert_eq!(
        c.report().peer_signature_scheme,
        Some(SignatureScheme::EcdsaSecp256r1Sha256)
    );
    let d = diagnostic(c.report());
    // The key exchange reached CNSA, the signature did not.
    assert!(!d.reached);
    let accepted = &d.classical_acceptances;
    assert!(accepted.contains(&"sigscheme:ecdsa-secp256r1-sha256".to_string()));
    assert!(accepted.contains(&"key:ecdsa-p256".to_string()));
    assert!(d.recommendations.join(" ").contains("ECDSA P-384"));
}

/// A server under the default never ends in classical-only key exchange: a
/// client that offers only X25519, P-384 or P-256 is refused.
#[test]
fn a_default_server_refuses_a_classical_only_client() {
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");
    for group in [
        NamedGroup::X25519,
        NamedGroup::Secp384r1,
        NamedGroup::Secp256r1,
    ] {
        let mut cc = pki.client_config(Profile::Compat);
        cc.common.groups = vec![group];
        let f = connect(
            Arc::new(cc),
            Arc::new(pki.server_config(Profile::Default)),
            "default.test",
        )
        .err()
        .unwrap_or_else(|| panic!("a client offering only {group:?} was accepted"));
        assert!(f.server.is_some(), "{group:?}: {f:?}");
    }
}

/// D5a: a default client reaches a server that offers no post-quantum hybrid,
/// and the report says so: not quantum-safe, why, and the recommendation.
#[test]
fn a_default_client_reaches_a_classical_only_server_flagged() {
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");
    for group in [
        NamedGroup::X25519,
        NamedGroup::Secp384r1,
        NamedGroup::Secp256r1,
    ] {
        let mut sc = pki.server_config(Profile::Compat);
        sc.common.groups = vec![group];
        let (c, _) = connect(
            Arc::new(pki.client_config(Profile::Default)),
            Arc::new(sc),
            "default.test",
        )
        .unwrap_or_else(|f| panic!("{group:?}: {f:?}"));
        let r = c.report();
        assert_eq!(r.group, Some(group));
        assert!(!r.has(Property::PostQuantumKeyExchange));
        let d = diagnostic(r);
        assert!(!d.reached && !d.quantum_safe);
        assert!(d.reasons.join(" ").contains("NOT QUANTUM-SAFE"));
        assert!(d.recommendations.join(" ").contains(
            "the peer can enable SecP384r1MLKEM1024 (RFC 10024), as IronSocketLayer does"
        ));
        assert!(r.to_json().contains(r#""quantumSafe":false"#));
    }
    // A post-quantum session is quantum-safe, and says so.
    let (c, _) = connect(
        Arc::new(pki.client_config(Profile::Default)),
        Arc::new(pki.server_config(Profile::Default)),
        "default.test",
    )
    .unwrap();
    assert!(diagnostic(c.report()).quantum_safe);
    assert!(c.report().to_json().contains(r#""quantumSafe":true"#));
}

/// The compatibility profile is the way back: it still reaches an
/// X25519-only server, and is not what you get by default.
#[test]
fn the_compat_profile_still_reaches_an_x25519_only_server() {
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");
    let mut sc = pki.server_config(Profile::Compat);
    sc.common.groups = vec![NamedGroup::X25519];
    let (c, _) = connect(
        Arc::new(pki.client_config(Profile::Compat)),
        Arc::new(sc),
        "default.test",
    )
    .unwrap();
    assert_eq!(c.report().group, Some(NamedGroup::X25519));
    assert!(!c.report().has(Property::PostQuantumKeyExchange));
}

/// The fixed-capacity engine needs room for both initial key shares of the
/// default: SecP384r1MLKEM1024 (private 3216, public 1665) and X25519MLKEM768
/// (2432, 1216). Documented in README.md; this is the number it quotes.
#[test]
fn the_default_needs_this_much_fixed_key_storage() {
    let (mut private, mut public) = (0, 0);
    for g in Profile::Default.groups() {
        let (sk, client, _, _) = kx::storage_lengths(*g).unwrap();
        private += sk;
        public += client;
    }
    assert_eq!((private, public), (5648, 2881));
    assert_eq!(Profile::Default.initial_key_shares(), 2);
}
