//! `profile:default` is CNSA first, post-quantum fallback (owner decision D5,
//! 2026-12-03; NSA CSA PP-26-4956): SecP384r1MLKEM1024 first, X25519MLKEM768
//! second, never a classical-only group; TLS_AES_256_GCM_SHA384 first,
//! ChaCha20-Poly1305 second, no AES-128; ECDSA P-384 for what we sign with.
//! Where a session lands short of CNSA 2.0 the session report says so (D6).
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

/// No classical-only group, no lattice group alone, and no AES-128, anywhere
/// in the default; and the explicit compatibility profile is where they are.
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
/// share for each so a peer with only the second costs no round trip, and
/// nothing classical-only; AES-256-GCM then ChaCha20-Poly1305.
#[test]
fn the_default_client_offers_the_cnsa_hybrid_then_the_fallback() {
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");
    let ch = client_hello(pki.client_config(Profile::Default));
    assert_eq!(ch.groups, [CNSA_HYBRID, FALLBACK_HYBRID]);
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

/// The default never ends in classical-only key exchange: a server that
/// offers only X25519, or only classical P-384, is refused, and so is a
/// client that offers only those, whichever side we are.
#[test]
fn classical_only_peers_are_refused_in_both_directions() {
    let pki = Pki::new(KeyKind::EcdsaP384, "default.test");
    for group in [
        NamedGroup::X25519,
        NamedGroup::Secp384r1,
        NamedGroup::Secp256r1,
    ] {
        // A peer server (the compatibility profile, narrowed to one group).
        let mut sc = pki.server_config(Profile::Compat);
        sc.common.groups = vec![group];
        let f = connect(
            Arc::new(pki.client_config(Profile::Default)),
            Arc::new(sc),
            "default.test",
        )
        .err()
        .unwrap_or_else(|| panic!("a server offering only {group:?} was accepted"));
        assert!(f.client.is_some() || f.server.is_some(), "{group:?}");

        // A peer client.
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
