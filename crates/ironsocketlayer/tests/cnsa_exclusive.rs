//! REQ-CFG-012: the national-security profile, `profile:cnsa-2`, is hybrid
//! and exclusive.
//!
//! NSA CSA PP-26-4956 (December 2026), action 5: "After upgrading, configure
//! the product to exclusively use the approved cryptography profile. Do not
//! leave non-PQC defaults in place." The owner's decisions D1 and D3
//! (2026-12-03) fix what the profile is: SecP384r1MLKEM1024 (RFC 10024),
//! TLS_AES_256_GCM_SHA384, and ECDSA P-384 with SHA-384 until a composite
//! ML-DSA-87 + ECDSA-P384 signature has a TLS code point. Never a lattice
//! algorithm alone.
//!
//! These tests enumerate what the profile names, what a configuration under
//! it may hold, what its client puts on the wire and what its handshakes
//! accept, and fail on anything outside the allow-list below.
//!
//! Approved mode is process-global, so this is its own test binary.

mod common;

use std::sync::Arc;

use common::*;
use ironsocketlayer::config::{ClientAuth, ClientConfig, PeerVerification, Profile, ServerConfig};
use ironsocketlayer::crypto::kx;
use ironsocketlayer::crypto::sign::{self, KeyKind, VERIFY_SCHEMES};
use ironsocketlayer::enums::{CipherSuite, NamedGroup, SignatureScheme};
use ironsocketlayer::msgs::ClientHello;
use ironsocketlayer::record::{self, IMPLEMENTED_SUITES};
use ironsocketlayer::report::Property;
use ironsocketlayer::{Connection, ErrorKind};

/// The allow-list. When IronCrypto's MLDSA87-ECDSA-P384 composite and its
/// TLS code point exist, the composite scheme is added to `SCHEMES` here and
/// to `Profile::Cnsa2.schemes()`, together; nothing else is.
const SUITES: &[CipherSuite] = &[CipherSuite::TlsAes256GcmSha384];
const GROUPS: &[NamedGroup] = &[NamedGroup::SecP384r1MlKem1024];
const SCHEMES: &[SignatureScheme] = &[SignatureScheme::EcdsaSecp384r1Sha384];

/// The IronCrypto primitives beneath them: ML-KEM-1024, AES-256 and SHA-384
/// from CNSA 2.0 (the CSA's Table I), P-384 ECDH and ECDSA from CNSA 1.0
/// (Table II).
const PRIMITIVES: &[&str] = &[
    "ml-kem-1024",
    "ecdh-p384",
    "ecdsa-p384-sha384",
    "aes-256-gcm",
    "sha2-384",
    "hmac-sha2-384",
    "hkdf-sha2-384",
];

const EXCLUSIVE: &str =
    "a CNSA profile is exclusive: every suite, group and scheme must be one of the profile's own";

fn is_lattice_alone_scheme(s: SignatureScheme) -> bool {
    matches!(
        s,
        SignatureScheme::MlDsa44 | SignatureScheme::MlDsa65 | SignatureScheme::MlDsa87
    )
}

/// What the profile names, in the library and in the ontology, is exactly
/// the allow-list, and every primitive beneath it is a CNSA one. No group is
/// lattice-alone and no scheme is ML-DSA alone.
#[test]
fn the_profile_names_only_the_cnsa_hybrid() {
    let p = Profile::Cnsa2;
    for s in p.suites() {
        assert!(SUITES.contains(s), "suite {s:?} is outside the profile");
        for id in ironsocketlayer::policy::suite_ic_ids(*s) {
            assert!(PRIMITIVES.contains(&id), "{s:?} uses {id}");
        }
    }
    for g in p.groups() {
        assert!(GROUPS.contains(g), "group {g:?} is outside the profile");
        assert!(kx::is_hybrid(*g), "{g:?} is not a hybrid");
        for id in kx::ic_ids(*g) {
            assert!(PRIMITIVES.contains(id), "{g:?} uses {id}");
        }
    }
    for s in p.schemes() {
        assert!(SCHEMES.contains(s), "scheme {s:?} is outside the profile");
        assert!(!is_lattice_alone_scheme(*s), "{s:?} is ML-DSA alone");
        let id = sign::ic_id(*s).unwrap();
        assert!(PRIMITIVES.contains(&id), "{s:?} uses {id}");
    }
    assert_eq!(p.suites(), SUITES);
    assert_eq!(p.groups(), GROUPS);
    assert_eq!(p.schemes(), SCHEMES);
    assert!(p.requires_fips() && p.is_cnsa());

    let entry = isl_ontology::profiles::get("profile:cnsa-2").unwrap();
    let ids = |v: &[&'static str]| v.to_vec();
    assert_eq!(
        ids(entry.suites),
        SUITES.iter().map(|s| s.id()).collect::<Vec<_>>()
    );
    assert_eq!(
        ids(entry.groups),
        GROUPS.iter().map(|g| g.id()).collect::<Vec<_>>()
    );
    assert_eq!(
        ids(entry.sigschemes),
        SCHEMES.iter().map(|s| s.id()).collect::<Vec<_>>()
    );
    assert!(entry.fips_gate && entry.post_quantum_required);
}

/// A configuration under the profile may narrow it but not add to it: every
/// implemented suite, group and scheme outside the allow-list is refused at
/// validation, appended or substituted, at a client and at a server. ECH,
/// whose HPKE runs over X25519, is refused too.
#[test]
fn nothing_outside_the_profile_can_be_configured() {
    ironsocketlayer::policy::enable_fips().unwrap();
    let pki = Pki::with_kinds(KeyKind::EcdsaP384, KeyKind::EcdsaP384, "nss.test");
    pki.client_config(Profile::Cnsa2).validate().unwrap();
    pki.server_config(Profile::Cnsa2).validate().unwrap();

    let refused = |r: ironsocketlayer::Result<()>, what: &str| {
        let e = r.expect_err(what);
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{what}");
        assert_eq!(e.context(), EXCLUSIVE, "{what}");
    };
    type Edit = Box<dyn Fn(&mut ironsocketlayer::config::Common)>;
    let mut edits: Vec<(String, Edit)> = Vec::new();
    for s in IMPLEMENTED_SUITES
        .iter()
        .copied()
        .filter(|s| !SUITES.contains(s))
    {
        edits.push((format!("adding {s:?}"), Box::new(move |c| c.suites.push(s))));
        edits.push((
            format!("replacing with {s:?}"),
            Box::new(move |c| c.suites = vec![s]),
        ));
    }
    for g in kx::IMPLEMENTED_GROUPS
        .iter()
        .copied()
        .filter(|g| !GROUPS.contains(g))
    {
        edits.push((format!("adding {g:?}"), Box::new(move |c| c.groups.push(g))));
        edits.push((
            format!("replacing with {g:?}"),
            Box::new(move |c| c.groups = vec![g]),
        ));
    }
    for s in VERIFY_SCHEMES
        .iter()
        .copied()
        .filter(|s| !SCHEMES.contains(s))
    {
        edits.push((
            format!("adding {s:?}"),
            Box::new(move |c| c.schemes.push(s)),
        ));
    }
    assert!(edits.len() > 20, "the enumeration is empty");
    for (what, edit) in &edits {
        let mut c = pki.client_config(Profile::Cnsa2);
        edit(&mut c.common);
        refused(c.validate(), &format!("client: {what}"));
        let mut s = pki.server_config(Profile::Cnsa2);
        edit(&mut s.common);
        refused(s.validate(), &format!("server: {what}"));
    }

    // ECH needs HPKE over X25519. In a build with --cfg ic_approved_only it
    // is refused earlier, for want of HPKE, with its own message.
    let mut c = pki.client_config(Profile::Cnsa2);
    c.ech_configs = Some(vec![0; 8]);
    assert_eq!(c.validate().unwrap_err().kind(), ErrorKind::InvalidConfig);
    #[cfg(not(ic_approved_only))]
    {
        assert_eq!(
            c.validate().unwrap_err().context(),
            "ECH uses HPKE over X25519, which a CNSA profile excludes"
        );
        let mut s = pki.server_config(Profile::Cnsa2);
        s.ech = Some(Arc::new(
            ironsocketlayer::ech::EchServer::generate(
                1,
                "nss.test",
                64,
                &mut ic_drbg::Rng::from_os().unwrap(),
            )
            .unwrap(),
        ));
        assert_eq!(
            s.validate().unwrap_err().context(),
            "ECH uses HPKE over X25519, which a CNSA profile excludes"
        );
    }
}

/// What the client puts on the wire is the profile and nothing else: its
/// suites, groups, key shares and signature algorithms.
#[test]
fn the_client_offers_only_the_profile() {
    ironsocketlayer::policy::enable_fips().unwrap();
    let pki = Pki::with_kinds(KeyKind::EcdsaP384, KeyKind::EcdsaP384, "nss.test");
    let mut c =
        Connection::client(Arc::new(pki.client_config(Profile::Cnsa2)), "nss.test").unwrap();
    let mut flight = c.take_tls();
    let rec = record::take_record(&mut flight).unwrap().unwrap();
    let ch = ClientHello::decode(&rec.body[4..]).unwrap();
    assert_eq!(ch.suites, SUITES);
    assert_eq!(ch.groups, GROUPS);
    assert_eq!(
        ch.key_shares.iter().map(|(g, _)| *g).collect::<Vec<_>>(),
        GROUPS
    );
    for s in ch.sig_algs.iter().chain(ch.sig_algs_cert.iter().flatten()) {
        assert!(SCHEMES.contains(s), "the client offers {s:?}");
    }
    // ECH GREASE would put an extension carrying HPKE over X25519 on the
    // wire: off under the profile (owner decision D5).
    assert!(ch.ech.is_none(), "the client sent a GREASE ECH extension");
}

/// ECH GREASE is off under the CNSA profiles and cannot be turned on, with
/// the engine that allocates and with the fixed-capacity one; off is the
/// profile's own setting, not a relaxation; the default profile still sends
/// it.
#[test]
fn ech_grease_is_off_under_the_profile() {
    ironsocketlayer::policy::enable_fips().unwrap();
    let pki = Pki::with_kinds(KeyKind::EcdsaP384, KeyKind::EcdsaP384, "nss.test");
    for p in [Profile::Cnsa2, Profile::Cnsa1] {
        let c = pki.client_config(p);
        assert!(!c.ech_grease, "{p:?}");
        assert!(c.relaxations().is_empty(), "{p:?}");
        c.validate().unwrap();
        let mut c = pki.client_config(p);
        c.ech_grease = true;
        let e = c.validate().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig);
        assert_eq!(
            e.context(),
            "GREASE ECH offers HPKE over X25519, which a CNSA profile excludes"
        );
    }
    assert!(!Profile::Cnsa2.sends_ech_grease());
    assert!(Profile::Default.sends_ech_grease());
    assert!(pki.client_config(Profile::Fips140_3).ech_grease);
}

/// A handshake under the profile negotiates the hybrid, AES-256 and ECDSA
/// P-384, and a peer that offers only something outside the profile is
/// refused, whichever side it is: a lattice-only group, a weaker suite, a
/// classical-only group, or an ML-DSA-87 chain alone.
#[test]
fn handshakes_use_the_hybrid_and_refuse_outsiders() {
    ironsocketlayer::policy::enable_fips().unwrap();
    let pki = Pki::with_kinds(KeyKind::EcdsaP384, KeyKind::EcdsaP384, "nss.test");
    let client = pki
        .client_config(Profile::Cnsa2)
        .with_identity(pki.client_identity(KeyKind::EcdsaP384, "agent"));
    let server = pki
        .server_config(Profile::Cnsa2)
        .with_client_auth(ClientAuth::Required(PeerVerification::Roots(pki.roots())));
    let (mut c, mut s) = connect(Arc::new(client), Arc::new(server), "nss.test").unwrap();
    exchange(&mut c, &mut s);
    for r in [c.report(), s.report()] {
        assert_eq!(r.profile, "profile:cnsa-2");
        assert_eq!(r.group, Some(NamedGroup::SecP384r1MlKem1024));
        assert_eq!(r.suite, Some(CipherSuite::TlsAes256GcmSha384));
        assert_eq!(
            r.peer_signature_scheme,
            Some(SignatureScheme::EcdsaSecp384r1Sha384)
        );
        assert!(r.has(Property::PostQuantumKeyExchange));
        assert!(r.has(Property::FipsApprovedAlgorithms), "{}", r.to_json());
        assert!(r.has(Property::MutualAuthentication));
        // Authentication is classical until the composite exists, and the
        // report does not claim otherwise.
        assert!(!r.has(Property::PostQuantumAuthentication));
    }

    // A server outside the profile: another profile, narrowed to one thing.
    let other_server = |p: &Pki, suite: CipherSuite, group: NamedGroup| {
        let mut sc = p.server_config(Profile::Fips140_3);
        sc.common.suites = vec![suite];
        sc.common.groups = vec![group];
        Arc::new(sc)
    };
    let mldsa = Pki::with_kinds(KeyKind::MlDsa87, KeyKind::MlDsa87, "nss.test");
    for (what, p, suite, group) in [
        (
            "ML-KEM-1024 alone",
            &pki,
            CipherSuite::TlsAes256GcmSha384,
            NamedGroup::MlKem1024,
        ),
        (
            "classical P-384 alone",
            &pki,
            CipherSuite::TlsAes256GcmSha384,
            NamedGroup::Secp384r1,
        ),
        (
            "AES-128",
            &pki,
            CipherSuite::TlsAes128GcmSha256,
            NamedGroup::SecP384r1MlKem1024,
        ),
        (
            "an ML-DSA-87 chain alone",
            &mldsa,
            CipherSuite::TlsAes256GcmSha384,
            NamedGroup::SecP384r1MlKem1024,
        ),
    ] {
        let mut cc = pki.client_config(Profile::Cnsa2);
        let mut roots = pki.roots();
        roots.add_der(&mldsa.ca_cert).unwrap();
        cc.verification = PeerVerification::Roots(roots);
        let f = connect(Arc::new(cc), other_server(p, suite, group), "nss.test")
            .err()
            .unwrap_or_else(|| panic!("a server offering {what} was accepted"));
        assert!(f.client.is_some() || f.server.is_some(), "{what}");
    }

    // A client outside the profile, against the profile's server.
    for (what, suite, group) in [
        (
            "ML-KEM-1024 alone",
            CipherSuite::TlsAes256GcmSha384,
            NamedGroup::MlKem1024,
        ),
        (
            "SecP256r1MLKEM768",
            CipherSuite::TlsAes256GcmSha384,
            NamedGroup::SecP256r1MlKem768,
        ),
        (
            "AES-128",
            CipherSuite::TlsAes128GcmSha256,
            NamedGroup::SecP384r1MlKem1024,
        ),
    ] {
        let mut cc: ClientConfig = pki.client_config(Profile::Fips140_3);
        cc.common.suites = vec![suite];
        cc.common.groups = vec![group];
        let sc: ServerConfig = pki.server_config(Profile::Cnsa2);
        let f = connect(Arc::new(cc), Arc::new(sc), "nss.test")
            .err()
            .unwrap_or_else(|| panic!("a client offering {what} was accepted"));
        assert!(f.server.is_some(), "{what}: {f:?}");
    }
}
