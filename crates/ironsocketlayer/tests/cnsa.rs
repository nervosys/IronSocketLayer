//! What the CNSA profiles refuse beyond their algorithm lists: RFC 9151 for
//! `profile:cnsa-1`, and the same TLS rules (draft-becker-cnsa2-tls-profile-05)
//! for the hybrid national-security profile `profile:cnsa-2`. And what they
//! refuse of a chain by their algorithm lists: RFC 8603 for CNSA 1.0, and
//! P-384 alone for the hybrid profile, whose only signature is ECDSA P-384
//! until a composite exists (REQ-CFG-012; `tests/cnsa_exclusive.rs`).
//!
//! Approved mode is process-global, so this is its own test binary, with the
//! module brought up first in its one test.

mod common;

use std::sync::Arc;

use common::*;
use ironsocketlayer::config::{
    ClientAuth, ClientConfig, EarlyDataPolicy, ExternalPsk, Identity, PeerVerification, Profile,
    ServerConfig,
};
use ironsocketlayer::crypto::sign::{KeyKind, SigningKey};
use ironsocketlayer::crypto::HashAlg;
use ironsocketlayer::report::Property;
use ironsocketlayer::x509::{self, CertificateParams};
use ironsocketlayer::ErrorKind;

fn psk() -> ExternalPsk {
    ExternalPsk::new(b"sensor-17", &[0x42; 48], HashAlg::Sha384).unwrap()
}

/// A CA certificate with an RSA key of `bits`, which nothing on a path
/// needs: it only rides along in a Certificate message.
fn stray_rsa_certificate(bits: usize) -> Vec<u8> {
    let mut rng = ic_drbg::Rng::from_os().unwrap();
    stray_certificate(&SigningKey::rsa(ic_rsa::generate(bits, &mut rng).unwrap()).unwrap())
}

/// A CA certificate for `key`, which nothing on a path needs.
fn stray_certificate(key: &SigningKey) -> Vec<u8> {
    let mut rng = ic_drbg::Rng::from_os().unwrap();
    x509::self_signed(
        &{
            let mut params =
                CertificateParams::new("Stray RSA CA", now() - 3600, now() + 3600, [7; 16]);
            params.is_ca = true;
            params
        },
        key,
        &mut rng,
    )
    .unwrap()
}

#[test]
fn the_cnsa_profiles_refuse_what_their_tls_profiles_forbid() {
    ironsocketlayer::policy::enable_fips().unwrap();
    let pki = Pki::with_kinds(KeyKind::EcdsaP384, KeyKind::EcdsaP384, "server.test");
    let nss = Pki::with_kinds(KeyKind::EcdsaP384, KeyKind::EcdsaP384, "server.test");

    // REQ-CFG-007: neither profile validates with early data or with an
    // external PSK standing in for certificates (RFC 9151 sections 7.3 and
    // 4.2; the CNSA 2.0 draft, sections 12 and 9). Without either, both do.
    for (profile, p) in [(Profile::Cnsa1, &pki), (Profile::Cnsa2, &nss)] {
        p.client_config(profile).validate().unwrap();
        p.server_config(profile).validate().unwrap();

        let mut c = p.client_config(profile);
        c.early_data = true;
        let e = c.validate().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{profile:?}");
        assert_eq!(e.context(), "the CNSA profiles forbid early data");

        let mut s = p.server_config(profile);
        s.early_data = Some(EarlyDataPolicy::new(1024));
        let e = s.validate().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{profile:?}");
        assert_eq!(e.context(), "the CNSA profiles forbid early data");

        let mut c = p.client_config(profile);
        c.external_psk = Some(psk());
        let e = c.validate().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{profile:?}");
        assert!(e.context().contains("external PSK"), "{}", e.context());

        let mut s = p.server_config(profile);
        s.external_psks = vec![psk()];
        let e = s.validate().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{profile:?}");
        assert!(e.context().contains("external PSK"), "{}", e.context());

        let e = ClientConfig::external_psk(profile, psk())
            .unwrap()
            .validate()
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{profile:?}");
        let e = ServerConfig::external_psk_only(profile, vec![psk()])
            .unwrap()
            .validate()
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{profile:?}");
    }
    // The refusal is the profile's: the same settings validate elsewhere.
    let mut c = pki.client_config(Profile::Fips140_3);
    c.early_data = true;
    c.validate().unwrap();
    let mut s = pki.server_config(Profile::Fips140_3);
    s.early_data = Some(EarlyDataPolicy::new(1024));
    s.external_psks = vec![psk()];
    s.validate().unwrap();

    // REQ-CFG-008: under CNSA 1.0 an RSA key on a peer's chain must be 3072
    // or 4096 bits (RFC 9151 section 5.2). A 2048-bit RSA certificate that
    // path validation never needs is enough to refuse the peer, as a server
    // and as a client; a 3072-bit one is not, and neither is the 2048-bit
    // one under another profile.
    let small = stray_rsa_certificate(2048);
    let large = stray_rsa_certificate(3072);
    let server_with = |extra: &[u8], profile| {
        let mut chain = pki.server_chain.clone();
        chain.push(extra.to_vec());
        let id = Identity {
            chain,
            ..pki.server_identity()
        };
        Arc::new(ServerConfig::new(profile, id).unwrap())
    };
    let f = connect(
        Arc::new(pki.client_config(Profile::Cnsa1)),
        server_with(&small, Profile::Cnsa1),
        "server.test",
    )
    .expect_err("a 2048-bit RSA key on the server's chain");
    let e = f.client.unwrap();
    assert_eq!(e.kind(), ErrorKind::PolicyViolation);
    assert_eq!(
        e.context(),
        "CNSA 1.0 allows RSA moduli of 3072 or 4096 bits only"
    );
    connect(
        Arc::new(pki.client_config(Profile::Cnsa1)),
        server_with(&large, Profile::Cnsa1),
        "server.test",
    )
    .map_err(|f| f.client)
    .unwrap();
    connect(
        Arc::new(pki.client_config(Profile::Fips140_3)),
        server_with(&small, Profile::Fips140_3),
        "server.test",
    )
    .map_err(|f| f.client)
    .unwrap();
    // The hybrid national-security profile has no RSA at all: even a
    // 3072-bit key riding along is refused (REQ-CFG-012).
    let f = connect(
        Arc::new(pki.client_config(Profile::Cnsa2)),
        server_with(&large, Profile::Cnsa2),
        "server.test",
    )
    .expect_err("an RSA key on the server's chain under profile:cnsa-2");
    assert_eq!(f.client.unwrap().kind(), ErrorKind::PolicyViolation);

    // The same rule for a client's chain, at the server.
    let client_with = |extra: &[u8]| {
        let mut id = pki.client_identity(KeyKind::EcdsaP384, "agent");
        id.chain.push(extra.to_vec());
        Arc::new(pki.client_config(Profile::Cnsa1).with_identity(id))
    };
    let server = Arc::new(
        pki.server_config(Profile::Cnsa1)
            .with_client_auth(ClientAuth::Required(PeerVerification::Roots(pki.roots()))),
    );
    let f = connect(client_with(&small), server.clone(), "server.test")
        .expect_err("a 2048-bit RSA key on the client's chain");
    assert_eq!(f.server.unwrap().kind(), ErrorKind::PolicyViolation);
    connect(client_with(&large), server, "server.test")
        .map_err(|f| f.server)
        .unwrap();

    // And for a chain the server asks for after the handshake.
    for (extra, accepted) in [(&small, false), (&large, true)] {
        let mut id = pki.client_identity(KeyKind::EcdsaP384, "agent");
        id.chain.push(extra.clone());
        let mut cc = pki.client_config(Profile::Cnsa1).with_identity(id);
        cc.post_handshake_auth = true;
        let sc = pki
            .server_config(Profile::Cnsa1)
            .with_client_auth(ClientAuth::OnDemand(PeerVerification::Roots(pki.roots())));
        let (mut c, mut s) = connect(Arc::new(cc), Arc::new(sc), "server.test")
            .map_err(|f| f.client)
            .unwrap();
        s.request_client_auth().unwrap();
        let mut outcome = Ok(());
        for _ in 0..3 {
            let to_client = s.take_tls();
            let _ = c.read_tls(&to_client);
            let to_server = c.take_tls();
            if let Err(e) = s.read_tls(&to_server) {
                outcome = Err(e);
                break;
            }
        }
        if accepted {
            outcome.unwrap();
            assert!(s.report().has(Property::MutualAuthentication));
        } else {
            assert_eq!(outcome.unwrap_err().kind(), ErrorKind::PolicyViolation);
        }
    }

    // REQ-CFG-009: every certificate a peer presents under a CNSA profile
    // carries a key of the profile, whether the path uses it or not (RFC
    // 8603 section 4.1 for CNSA 1.0; P-384 alone for the hybrid profile,
    // REQ-CFG-012, so an ML-DSA-87 key alone is refused). The same
    // certificate riding along under another profile is no objection.
    let stray = |kind| {
        stray_certificate(
            &SigningKey::generate(kind, &mut ic_drbg::Rng::from_os().unwrap()).unwrap(),
        )
    };
    for (profile, p, kind, accepted) in [
        (Profile::Cnsa1, &pki, KeyKind::EcdsaP384, true),
        (Profile::Cnsa1, &pki, KeyKind::EcdsaP256, false),
        // No Ed25519 key can be made with --cfg ic_approved_only.
        #[cfg(not(ic_approved_only))]
        (Profile::Cnsa1, &pki, KeyKind::Ed25519, false),
        (Profile::Cnsa1, &pki, KeyKind::MlDsa87, false),
        (Profile::Fips140_3, &pki, KeyKind::EcdsaP256, true),
        (Profile::Cnsa2, &nss, KeyKind::EcdsaP384, true),
        (Profile::Cnsa2, &nss, KeyKind::MlDsa87, false),
        (Profile::Cnsa2, &nss, KeyKind::MlDsa65, false),
        (Profile::Cnsa2, &nss, KeyKind::EcdsaP256, false),
        (Profile::Cnsa2, &nss, KeyKind::EcdsaP521, false),
    ] {
        let what = format!("{profile:?}: a {kind:?} key riding along");
        let extra = stray(kind);
        // On the server's chain, at the client.
        let mut chain = p.server_chain.clone();
        chain.push(extra.clone());
        let id = Identity {
            chain,
            ..p.server_identity()
        };
        let server = Arc::new(ServerConfig::new(profile, id).unwrap());
        let outcome = connect(Arc::new(p.client_config(profile)), server, "server.test");
        match outcome {
            Ok(_) => assert!(accepted, "{what} was accepted by the client"),
            Err(f) => {
                assert!(!accepted, "{what}: {:?}", f.client);
                assert_eq!(
                    f.client.unwrap().kind(),
                    ErrorKind::PolicyViolation,
                    "{what}"
                );
            }
        }
        // On the client's chain, at the server.
        let mut id = p.client_identity(KeyKind::EcdsaP384, "agent");
        id.chain.push(extra);
        let server = Arc::new(
            p.server_config(profile)
                .with_client_auth(ClientAuth::Required(PeerVerification::Roots(p.roots()))),
        );
        let client = Arc::new(p.client_config(profile).with_identity(id));
        match connect(client, server, "server.test") {
            Ok(_) => assert!(accepted, "{what} was accepted by the server"),
            Err(f) => {
                assert!(!accepted, "{what}: {:?}", f.server);
                assert_eq!(
                    f.server.unwrap().kind(),
                    ErrorKind::PolicyViolation,
                    "{what}"
                );
            }
        }
    }

    // Under a pin there is no path to validate, so only the profile's key
    // rule sees a certificate riding along: a client pinned under the hybrid
    // profile still refuses an ML-DSA-87 key on the server's chain.
    // REQ-CFG-012.
    for (kind, accepted) in [(KeyKind::EcdsaP384, true), (KeyKind::MlDsa87, false)] {
        let what = format!("pinned Cnsa2: a {kind:?} key riding along");
        let mut chain = nss.server_chain.clone();
        chain.push(stray(kind));
        let id = Identity {
            chain,
            ..nss.server_identity()
        };
        let server = Arc::new(ServerConfig::new(Profile::Cnsa2, id).unwrap());
        let client = Arc::new(ClientConfig::pinned(Profile::Cnsa2, &nss.server_spki()).unwrap());
        match connect(client, server, "server.test") {
            Ok(_) => assert!(accepted, "{what} was accepted"),
            Err(f) => {
                assert!(!accepted, "{what}: {:?}", f.client);
                assert_eq!(
                    f.client.unwrap().kind(),
                    ErrorKind::PolicyViolation,
                    "{what}"
                );
            }
        }
    }

    // Every certificate is signed with the profile's own algorithm: ECDSA
    // P-384 or RSA with SHA-384 for CNSA 1.0 (RFC 8603 section 4), ECDSA
    // P-384 for the hybrid profile. A leaf key the profile allows does not
    // carry a chain whose CA signed with anything else. The server is under
    // another profile, so that it will present the chain.
    let presents = |ca: KeyKind, leaf: KeyKind, group| {
        let p = Pki::with_kinds(ca, leaf, "server.test");
        let mut sc = p.server_config(Profile::Fips140_3);
        sc.common.groups = vec![group];
        sc.common.suites = vec![ironsocketlayer::enums::CipherSuite::TlsAes256GcmSha384];
        (p, Arc::new(sc))
    };
    use ironsocketlayer::enums::NamedGroup;
    let profile_allows = |_: Profile, leaf| leaf == KeyKind::EcdsaP384;
    for (profile, group, ca, leaf, accepted) in [
        (
            Profile::Cnsa1,
            NamedGroup::Secp384r1,
            KeyKind::EcdsaP384,
            KeyKind::EcdsaP384,
            true,
        ),
        (
            Profile::Cnsa1,
            NamedGroup::Secp384r1,
            KeyKind::EcdsaP256,
            KeyKind::EcdsaP384,
            false,
        ),
        (
            Profile::Cnsa1,
            NamedGroup::Secp384r1,
            KeyKind::EcdsaP521,
            KeyKind::EcdsaP384,
            false,
        ),
        (
            Profile::Cnsa1,
            NamedGroup::Secp384r1,
            KeyKind::MlDsa87,
            KeyKind::EcdsaP384,
            false,
        ),
        (
            Profile::Cnsa1,
            NamedGroup::Secp384r1,
            KeyKind::EcdsaP384,
            KeyKind::EcdsaP256,
            false,
        ),
        (
            Profile::Cnsa2,
            NamedGroup::SecP384r1MlKem1024,
            KeyKind::EcdsaP384,
            KeyKind::EcdsaP384,
            true,
        ),
        (
            Profile::Cnsa2,
            NamedGroup::SecP384r1MlKem1024,
            KeyKind::MlDsa87,
            KeyKind::EcdsaP384,
            false,
        ),
        (
            Profile::Cnsa2,
            NamedGroup::SecP384r1MlKem1024,
            KeyKind::EcdsaP256,
            KeyKind::EcdsaP384,
            false,
        ),
        (
            Profile::Cnsa2,
            NamedGroup::SecP384r1MlKem1024,
            KeyKind::EcdsaP384,
            KeyKind::MlDsa87,
            false,
        ),
    ] {
        let (p, server) = presents(ca, leaf, group);
        let outcome = connect(Arc::new(p.client_config(profile)), server, "server.test");
        let what = format!("{profile:?}: a {leaf:?} leaf under a {ca:?} CA");
        match outcome {
            Ok(_) => assert!(accepted, "{what} was accepted"),
            Err(f) => {
                assert!(!accepted, "{what}: {:?}", f.client);
                // A chain signed outside the suite is this client's refusal;
                // a leaf key outside it leaves the server nothing to sign
                // with, and the server says so.
                let expected = if profile_allows(profile, leaf) {
                    ErrorKind::PolicyViolation
                } else {
                    ErrorKind::PeerAlert
                };
                assert_eq!(f.client.map(|e| e.kind()), Some(expected), "{what}");
            }
        }
    }
}
