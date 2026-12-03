//! Features that make the safe path the default for agents: requirements
//! the library enforces rather than the caller checking afterwards.

mod common;
mod fixed_support;

use std::sync::Arc;

use common::*;
use fixed_support::Buffers;
use ironsocketlayer::config::{ClientAuth, EarlyDataPolicy, PeerVerification, Profile};
use ironsocketlayer::crypto::sign::KeyKind;
use ironsocketlayer::enums::{AlertDescription, NamedGroup};
use ironsocketlayer::fixed;
use ironsocketlayer::quic::{QuicConnection, Version};
use ironsocketlayer::report::{HandshakeState, Property};
use ironsocketlayer::{Connection, ErrorKind};

const NAME: &str = "server.test";

/// REQ-CONN-013: a client that requires post-quantum key exchange fails the
/// handshake, before it sends its Finished or any data, when the server
/// negotiates a classical group; with a hybrid group it connects. The default
/// client may fall back to a classical group (owner amendment D5a), which is
/// exactly when the requirement matters.
#[test]
fn a_client_requirement_fails_the_handshake_before_any_data() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let cc = Arc::new(
        pki.client_config(Profile::Default)
            .require(&[Property::PostQuantumKeyExchange]),
    );
    let mut classical = pki.server_config(Profile::Default);
    classical.common.groups = vec![NamedGroup::X25519];
    let failure = connect(cc.clone(), Arc::new(classical), NAME).unwrap_err();
    let e = failure.client.expect("the client refused");
    assert_eq!(e.kind(), ErrorKind::PolicyViolation, "{e}");
    assert_eq!(e.context(), "property:post-quantum-key-exchange");
    // The server never saw a client Finished.
    let s = failure.server.expect("the server heard the alert");
    assert_eq!(s.peer_alert(), Some(AlertDescription::InsufficientSecurity));

    // Step by step: once the client has failed it has nothing to send and
    // cannot send.
    let mut classical = pki.server_config(Profile::Default);
    classical.common.groups = vec![NamedGroup::X25519];
    let mut c = Connection::client(cc.clone(), NAME).unwrap();
    let mut s = Connection::server(Arc::new(classical)).unwrap();
    // The client has no X25519 share in its first flight, so the server
    // answers with a HelloRetryRequest first; the failure comes after it.
    s.read_tls(&c.take_tls()).unwrap();
    c.read_tls(&s.take_tls()).unwrap();
    s.read_tls(&c.take_tls()).unwrap();
    assert!(c.read_tls(&s.take_tls()).is_err());
    assert_ne!(c.state(), HandshakeState::Connected);
    assert!(c.send(b"secret").is_err());
    assert!(
        c.report()
            .events
            .iter()
            .any(|e| e.id == "event:required-property-missing"),
        "{}",
        c.report().to_json()
    );

    // Control: the default hybrid group meets the requirement.
    let (c, _) = connect(cc, Arc::new(pki.server_config(Profile::Default)), NAME).unwrap();
    assert!(c.report().has(Property::PostQuantumKeyExchange));
}

/// REQ-CFG-011: a strict peer only establishes connections through a hybrid,
/// in either TLS role.
#[test]
fn strict_hybrid_tls_connects_at_category_five_and_refuses_other_groups() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let strict_client = Arc::new(pki.client_config(Profile::PostQuantumHybrid));
    let strict_server = Arc::new(pki.server_config(Profile::PostQuantumHybrid));
    let (client, server) = connect(strict_client.clone(), strict_server.clone(), NAME).unwrap();
    for report in [client.report(), server.report()] {
        assert_eq!(report.group, Some(NamedGroup::SecP384r1MlKem1024));
        assert!(report.has(Property::PostQuantumKeyExchange));
    }

    for group in [NamedGroup::Secp384r1, NamedGroup::MlKem1024] {
        let mut other_client = pki.client_config(Profile::Default);
        let mut other_server = pki.server_config(Profile::Default);
        other_client.common.groups = vec![group];
        other_client.initial_key_shares = 1;
        other_server.common.groups = vec![group];
        let other_client = Arc::new(other_client);
        let other_server = Arc::new(other_server);
        assert!(connect(other_client.clone(), other_server.clone(), NAME).is_ok());
        assert!(connect(strict_client.clone(), other_server, NAME).is_err());
        assert!(connect(other_client, strict_server.clone(), NAME).is_err());
    }
}

/// REQ-CFG-011: SecP384r1MLKEM1024 comes before every other hybrid in each
/// profile that offers it, and the strict profile offers hybrids only.
#[test]
fn the_category_five_hybrid_is_first_wherever_it_is_offered() {
    use NamedGroup::*;
    for profile in Profile::ALL.iter().copied().filter(|p| p.available()) {
        let groups = profile.groups();
        if let Some(i) = groups.iter().position(|g| *g == SecP384r1MlKem1024) {
            assert!(
                groups[..i]
                    .iter()
                    .all(|g| !matches!(g, X25519MlKem768 | SecP256r1MlKem768)),
                "{profile:?}: {groups:?}"
            );
        }
    }
    assert_eq!(
        Profile::PostQuantumHybrid.groups(),
        &[SecP384r1MlKem1024, X25519MlKem768, SecP256r1MlKem768]
    );
}

/// REQ-CFG-011: X25519MLKEM768 remains as the interoperability fallback, and
/// it is the only way down: a strict endpoint never lands on a classical
/// group, even when the peer offers one first; a strict server asks a client
/// that supports SecP384r1MLKEM1024 for it instead of taking an earlier share.
#[test]
fn strict_hybrid_falls_back_only_to_another_hybrid_and_prefers_category_five() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let strict_client = Arc::new(pki.client_config(Profile::PostQuantumHybrid));
    let strict_server = Arc::new(pki.server_config(Profile::PostQuantumHybrid));

    // A peer that only has the category-3 hybrid: interoperability fallback.
    let mut legacy_server = pki.server_config(Profile::Default);
    legacy_server.common.groups = vec![NamedGroup::X25519MlKem768];
    let (client, server) = connect(strict_client.clone(), Arc::new(legacy_server), NAME).unwrap();
    for report in [client.report(), server.report()] {
        assert_eq!(report.group, Some(NamedGroup::X25519MlKem768));
    }

    // The compatibility client puts X25519 in its list and first flight; a
    // strict server still chooses the hybrid.
    let compat_client = Arc::new(pki.client_config(Profile::Compat));
    let (client, server) = connect(compat_client, strict_server.clone(), NAME).unwrap();
    for report in [client.report(), server.report()] {
        assert_eq!(report.group, Some(NamedGroup::X25519MlKem768));
    }
    // The default client leads with the category-5 hybrid and sends a share
    // for it, so the strict server takes it without a retry.
    let default_client = Arc::new(pki.client_config(Profile::Default));
    let (client, server) = connect(default_client, strict_server.clone(), NAME).unwrap();
    for report in [client.report(), server.report()] {
        assert_eq!(report.group, Some(NamedGroup::SecP384r1MlKem1024));
        assert!(!report.hello_retry);
    }

    // A client with one X25519MLKEM768 share that also supports the
    // category-5 hybrid: the strict server retries for the preferred group,
    // where a server with the same order outside the profile does not.
    let mut both = pki.client_config(Profile::Default);
    both.common.groups = vec![NamedGroup::X25519MlKem768, NamedGroup::SecP384r1MlKem1024];
    both.initial_key_shares = 1;
    let both = Arc::new(both);
    let (client, server) = connect(both.clone(), strict_server, NAME).unwrap();
    for report in [client.report(), server.report()] {
        assert_eq!(report.group, Some(NamedGroup::SecP384r1MlKem1024));
    }
    let mut loose = pki.server_config(Profile::Default);
    loose.common.groups = vec![NamedGroup::SecP384r1MlKem1024, NamedGroup::X25519MlKem768];
    let (client, _) = connect(both, Arc::new(loose), NAME).unwrap();
    assert_eq!(client.report().group, Some(NamedGroup::X25519MlKem768));

    // Category 5 only: a peer without it is refused, not downgraded.
    let mut only_five = pki.client_config(Profile::PostQuantumHybrid);
    only_five.common.groups = vec![NamedGroup::SecP384r1MlKem1024];
    let only_five = Arc::new(only_five);
    let mut legacy_server = pki.server_config(Profile::Default);
    legacy_server.common.groups = vec![NamedGroup::X25519MlKem768, NamedGroup::X25519];
    assert!(connect(only_five, Arc::new(legacy_server), NAME).is_err());
}

/// REQ-CFG-011: all engine constructors refuse nonhybrid entries in a strict
/// allowlist, even when it also contains a valid hybrid.
#[test]
fn strict_hybrid_configuration_refuses_downgrade_and_early_data() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let invalid = |err: Option<ironsocketlayer::Error>| {
        assert_eq!(
            err.expect("configuration accepted").kind(),
            ErrorKind::InvalidConfig
        );
    };

    for group in [NamedGroup::Secp384r1, NamedGroup::MlKem1024] {
        let mut client = pki
            .client_config(Profile::PostQuantumHybrid)
            .with_alpn(&[b"h3"]);
        let mut server = pki
            .server_config(Profile::PostQuantumHybrid)
            .with_alpn(&[b"h3"]);
        client.common.groups.push(group);
        server.common.groups.push(group);
        let client = Arc::new(client);
        let server = Arc::new(server);

        invalid(Connection::client(client.clone(), NAME).err());
        invalid(Connection::server(server.clone()).err());
        invalid(QuicConnection::client(client.clone(), NAME, b"client", Version::V1).err());
        invalid(QuicConnection::server(server.clone(), b"server", Version::V1).err());

        let (mut cb, mut sb) = (Buffers::new(), Buffers::new());
        let mut rng = ic_drbg::Rng::from_os().unwrap();
        invalid(
            fixed::Connection::client(
                &client,
                NAME,
                &mut rng,
                cb.storage(),
                fixed::Limits::default(),
            )
            .err(),
        );
        invalid(
            fixed::Connection::server(&server, &mut rng, sb.storage(), fixed::Limits::default())
                .err(),
        );
    }

    let mut client = pki.client_config(Profile::PostQuantumHybrid);
    let mut server = pki.server_config(Profile::PostQuantumHybrid);
    client.early_data = true;
    server.early_data = Some(EarlyDataPolicy::new(1024));
    invalid(client.validate().err());
    invalid(server.validate().err());
}

/// REQ-CONN-013: a server's requirement fails the handshake before it
/// accepts application data: a client's data sent straight after its
/// Finished never reaches the application.
#[test]
fn a_server_requirement_refuses_before_accepting_data() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let sc = Arc::new(
        pki.server_config(Profile::Default)
            .require(&[Property::PostQuantumAuthentication]),
    );
    let mut c = Connection::client(Arc::new(pki.client_config(Profile::Default)), NAME).unwrap();
    let mut s = Connection::server(sc).unwrap();
    s.read_tls(&c.take_tls()).unwrap();
    c.read_tls(&s.take_tls()).unwrap();
    // The client is done and sends data with its Finished.
    assert_eq!(c.state(), HandshakeState::Connected);
    c.send(b"privileged request").unwrap();
    let e = s.read_tls(&c.take_tls()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyViolation, "{e}");
    assert_eq!(e.context(), "property:post-quantum-authentication");
    let mut buf = [0u8; 64];
    assert_eq!(s.recv(&mut buf), 0, "no data reached the application");
}

/// REQ-CONN-013: the fixed-capacity engine enforces the same requirement.
#[test]
fn the_fixed_engine_enforces_requirements() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let mut cc = pki
        .client_config(Profile::Default)
        .require(&[Property::PostQuantumKeyExchange]);
    cc.tickets = None;
    cc.common.groups = vec![NamedGroup::X25519];
    let mut sc = pki.server_config(Profile::Default);
    sc.tickets = None;
    sc.common.groups = vec![NamedGroup::X25519];
    let (mut cb, mut sb) = (Buffers::new(), Buffers::new());
    let (mut cr, mut sr) = (
        ic_drbg::Rng::from_os().unwrap(),
        ic_drbg::Rng::from_os().unwrap(),
    );
    let mut c =
        fixed::Connection::client(&cc, NAME, &mut cr, cb.storage(), fixed::Limits::default())
            .unwrap();
    let mut s =
        fixed::Connection::server(&sc, &mut sr, sb.storage(), fixed::Limits::default()).unwrap();
    let mut failed = None;
    for _ in 0..4 {
        let n = c.outgoing().len();
        if n > 0 {
            let _ = s.receive(c.outgoing());
            c.consume_outgoing(n).unwrap();
        }
        let n = s.outgoing().len();
        if n > 0 {
            if let Err(e) = c.receive(s.outgoing()) {
                failed = Some(e);
                break;
            }
            s.consume_outgoing(n).unwrap();
        }
    }
    let e = failed.expect("the fixed client refused");
    assert_eq!(e.kind(), ErrorKind::PolicyViolation, "{e}");
    assert_eq!(e.context(), "property:post-quantum-key-exchange");
    assert_ne!(c.report().state, HandshakeState::Connected);
}

/// REQ-CONN-013: requirements that could not be checked in time, or could
/// never be met, are configuration errors.
#[test]
fn unenforceable_requirements_are_refused_at_configuration() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let refused = |r: ironsocketlayer::Result<()>| {
        assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidConfig);
    };
    // 0-RTT data goes out, or is delivered, before anything is proven.
    let mut cc = pki
        .client_config(Profile::Default)
        .require(&[Property::ServerAuthenticated]);
    cc.early_data = true;
    refused(cc.validate());
    let mut sc = pki
        .server_config(Profile::Default)
        .require(&[Property::ForwardSecrecy]);
    sc.early_data = Some(EarlyDataPolicy::new(1024));
    refused(sc.validate());
    // Mutual authentication without the means to get it.
    refused(
        pki.client_config(Profile::Default)
            .require(&[Property::MutualAuthentication])
            .validate(),
    );
    for auth in [
        ClientAuth::None,
        ClientAuth::Optional(PeerVerification::Roots(pki.roots())),
        ClientAuth::OnDemand(PeerVerification::Roots(pki.roots())),
    ] {
        refused(
            pki.server_config(Profile::Default)
                .with_client_auth(auth)
                .require(&[Property::MutualAuthentication])
                .validate(),
        );
    }
    // The meetable versions validate.
    pki.client_config(Profile::Default)
        .with_identity(pki.client_identity(KeyKind::EcdsaP256, "agent"))
        .require(&[Property::MutualAuthentication])
        .validate()
        .unwrap();
    pki.server_config(Profile::Default)
        .with_client_auth(ClientAuth::Required(PeerVerification::Roots(pki.roots())))
        .require(&[Property::MutualAuthentication])
        .validate()
        .unwrap();
}

/// REQ-CFG-005: every intent yields the configuration the ontology's
/// selector names: its profile, its ALPN, and its needs as requirements.
#[test]
fn every_intent_builds_the_recommended_configuration() {
    use ironsocketlayer::config::{ClientConfig, IntentPolicy, ServerConfig};
    use isl_ontology::select::{recommend, INTENTS};
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let policy = IntentPolicy::default();
    for intent in INTENTS {
        let rec = recommend(intent.id, &policy).unwrap();
        let cc = ClientConfig::for_intent(intent.id, &policy, pki.roots()).unwrap();
        assert_eq!(cc.common.profile.id(), rec.profile.id, "{}", intent.id);
        let alpn: Vec<&[u8]> = cc.common.alpn.iter().map(Vec::as_slice).collect();
        let want: Vec<&[u8]> = intent.alpn.iter().map(|p| p.as_bytes()).collect();
        assert_eq!(alpn, want, "{}", intent.id);
        let req = &cc.common.required_properties;
        assert!(
            req.contains(&Property::ServerAuthenticated),
            "{}",
            intent.id
        );
        assert_eq!(
            req.contains(&Property::PostQuantumKeyExchange),
            intent.post_quantum,
            "{}",
            intent.id
        );
        assert_eq!(
            req.contains(&Property::FipsApprovedAlgorithms),
            intent.fips,
            "{}",
            intent.id
        );
        assert_eq!(
            req.contains(&Property::MutualAuthentication),
            rec.mutual_auth,
            "{}",
            intent.id
        );
        let sc = ServerConfig::for_intent(intent.id, &policy, pki.server_identity()).unwrap();
        assert_eq!(sc.common.profile.id(), rec.profile.id, "{}", intent.id);
        assert!(!sc
            .common
            .required_properties
            .contains(&Property::ServerAuthenticated));
    }
}

/// REQ-CFG-005: policy flags move the choice as `isl recommend` does, and an
/// unknown intent is an error rather than a default.
#[test]
fn intent_policy_and_unknown_intents() {
    use ironsocketlayer::config::{ClientConfig, IntentPolicy};
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let both = IntentPolicy {
        require_fips: true,
        require_post_quantum: true,
        require_mutual_auth: false,
    };
    let cc = ClientConfig::for_intent("intent:https-client", &both, pki.roots()).unwrap();
    assert_eq!(cc.common.profile, Profile::Cnsa2);
    assert!(cc
        .common
        .required_properties
        .contains(&Property::PostQuantumKeyExchange));
    assert!(cc
        .common
        .required_properties
        .contains(&Property::FipsApprovedAlgorithms));
    let e = ClientConfig::for_intent(
        "intent:no-such-thing",
        &IntentPolicy::default(),
        pki.roots(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidConfig);
    assert_eq!(e.context(), "unknown intent");
}

/// REQ-CFG-005: agent-to-agent mTLS from the intent on both ends connects
/// with mutual authentication and post-quantum key exchange; without the
/// identity and client authentication the intent needs, it does not start.
#[test]
fn an_intent_configuration_connects_and_refuses_what_it_lacks() {
    use ironsocketlayer::config::{ClientConfig, IntentPolicy, ServerConfig};
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let policy = IntentPolicy::default();
    let intent = "intent:agent-to-agent-mtls";
    let bare = ClientConfig::for_intent(intent, &policy, pki.roots()).unwrap();
    assert_eq!(
        Connection::client(Arc::new(bare.clone()), NAME)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );
    let bare_server = ServerConfig::for_intent(intent, &policy, pki.server_identity()).unwrap();
    assert_eq!(
        Connection::server(Arc::new(bare_server.clone()))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );
    let cc = bare.with_identity(pki.client_identity(KeyKind::EcdsaP256, "agent-a"));
    let sc =
        bare_server.with_client_auth(ClientAuth::Required(PeerVerification::Roots(pki.roots())));
    let (c, s) = connect(Arc::new(cc), Arc::new(sc), NAME).unwrap();
    for r in [c.report(), s.report()] {
        assert!(r.has(Property::MutualAuthentication), "{}", r.to_json());
        assert!(r.has(Property::PostQuantumKeyExchange));
        assert_eq!(r.alpn.as_deref(), Some(&b"a2a/1"[..]));
    }
}

/// REQ-CFG-006: default configurations give up nothing; each relaxation is
/// listed when made, and only then.
#[test]
fn relaxations_are_listed_exactly() {
    use ironsocketlayer::config::{ClientConfig, ExternalPsk, Relaxation, Revocation};
    use ironsocketlayer::crypto::HashAlg;
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    assert!(pki.client_config(Profile::Default).relaxations().is_empty());
    assert!(pki.server_config(Profile::Default).relaxations().is_empty());

    let client = |edit: fn(&mut ClientConfig)| {
        let mut cc = pki.client_config(Profile::Default);
        edit(&mut cc);
        cc.relaxations()
    };
    assert_eq!(
        client(|c| c.revocation = Revocation::Off),
        [Relaxation::RevocationOff]
    );
    assert_eq!(client(|c| c.early_data = true), [Relaxation::EarlyData]);
    assert_eq!(client(|c| c.ech_grease = false), [Relaxation::NoEchGrease]);
    // GREASE is moot when real ECH is configured.
    assert!(client(|c| {
        c.ech_grease = false;
        c.ech_configs = Some(vec![0]);
    })
    .is_empty());
    // A pin is the peer's identity; it gives up nothing.
    let pinned = ClientConfig::pinned(Profile::Default, &pki.server_spki()).unwrap();
    assert!(pinned.relaxations().is_empty());

    let mut sc = pki.server_config(Profile::Default);
    sc.sni_fallback = true;
    assert_eq!(sc.relaxations(), [Relaxation::SniFallback]);
    let mut sc = pki.server_config(Profile::Default);
    sc.early_data = Some(EarlyDataPolicy::new(1024));
    assert_eq!(sc.relaxations(), [Relaxation::EarlyData]);
    // The Selfie guard matters only with external PSKs to guard.
    let mut sc = pki.server_config(Profile::Default);
    sc.selfie_guard = false;
    assert!(sc.relaxations().is_empty());
    sc.external_psks = vec![ExternalPsk::new(b"k", &[1; 32], HashAlg::Sha256).unwrap()];
    assert_eq!(sc.relaxations(), [Relaxation::SelfieGuardOff]);
}

/// REQ-CFG-006: every session reports its configuration's relaxations, in
/// the struct and in the JSON, on both sides.
#[test]
fn sessions_report_their_relaxations() {
    use ironsocketlayer::config::{Relaxation, Revocation};
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let mut cc = pki.client_config(Profile::Default);
    cc.revocation = Revocation::Off;
    let mut sc = pki.server_config(Profile::Default);
    sc.sni_fallback = true;
    let (c, s) = connect(Arc::new(cc), Arc::new(sc), NAME).unwrap();
    assert_eq!(c.report().relaxations, [Relaxation::RevocationOff]);
    assert!(c
        .report()
        .to_json()
        .contains(r#""relaxations":["relaxation:revocation-off"]"#));
    assert_eq!(s.report().relaxations, [Relaxation::SniFallback]);
    assert!(s
        .report()
        .to_json()
        .contains(r#""relaxations":["relaxation:sni-fallback"]"#));
    let (c, _) = connect(
        Arc::new(pki.client_config(Profile::Default)),
        Arc::new(pki.server_config(Profile::Default)),
        NAME,
    )
    .unwrap();
    assert!(c.report().to_json().contains(r#""relaxations":[]"#));
}

/// REQ-ERR-001: the recovery actions keep the error flags' meaning: a
/// peer's fault is never retried, only retryable kinds are retried or
/// reconnected, and only caller-correctable kinds ask the caller to fix
/// something.
#[test]
fn recovery_actions_agree_with_the_error_flags() {
    use ironsocketlayer::Recovery;
    let mut seen = std::collections::HashSet::new();
    for &k in ErrorKind::ALL {
        let r = k.recovery();
        seen.insert(r);
        if k.peer_fault() {
            assert_eq!(r, Recovery::Stop, "{}", k.id());
        }
        assert_eq!(
            k.retryable(),
            matches!(r, Recovery::Retry | Recovery::Reconnect) && k != ErrorKind::Closed,
            "{}",
            k.id()
        );
        if r == Recovery::FixCaller {
            assert!(k.caller_correctable(), "{}", k.id());
        }
        assert!(r.id().starts_with("recovery:"));
    }
    // Trust decisions are never the agent's alone.
    for k in [
        ErrorKind::UnknownCa,
        ErrorKind::CertificateNameMismatch,
        ErrorKind::PolicyViolation,
        ErrorKind::HandshakeFailure,
    ] {
        assert_eq!(k.recovery(), Recovery::AskUser, "{}", k.id());
    }
    assert_eq!(seen.len(), 8, "every action is used");
}

/// REQ-ERR-001: a failed connection says what to do, refined by its state:
/// an ECH rejection is a retry only when authenticated retry configurations
/// arrived, and otherwise a question for the user.
#[test]
fn a_failed_connection_says_what_to_do() {
    use ironsocketlayer::ech::EchServer;
    use ironsocketlayer::Recovery;
    // An untrusted server: ask the user, never trust it silently.
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let other = Pki::new(KeyKind::EcdsaP256, NAME);
    let failure = connect(
        Arc::new(other.client_config(Profile::Default)),
        Arc::new(pki.server_config(Profile::Default)),
        NAME,
    )
    .unwrap_err();
    assert_eq!(
        failure.client.unwrap().recovery(),
        Recovery::AskUser,
        "unknown CA"
    );
    // ECH: with and without retry configurations.
    const PUBLIC: &str = "public.test";
    let keys = |id| {
        Arc::new(
            EchServer::generate(id, PUBLIC, 64, &mut ic_drbg::Rng::from_os().unwrap()).unwrap(),
        )
    };
    let (stale, fresh) = (keys(1), keys(2));
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    for (server_keys, want) in [
        (Some(fresh), Recovery::RetryWithEchConfigs),
        (None, Recovery::AskUser),
    ] {
        let mut cc = pki.client_config(Profile::Default);
        cc.ech_configs = Some(stale.config_list().to_vec());
        let mut sc = ironsocketlayer::config::ServerConfig::new(
            Profile::Default,
            pki.identity_for(&[NAME, PUBLIC]),
        )
        .unwrap();
        sc.ech = server_keys;
        let mut c = Connection::client(Arc::new(cc), NAME).unwrap();
        let mut s = Connection::server(Arc::new(sc)).unwrap();
        for _ in 0..4 {
            let _ = s.read_tls(&c.take_tls());
            let _ = c.read_tls(&s.take_tls());
        }
        let e = c.error().expect("the client failed");
        assert_eq!(e.kind(), ErrorKind::EchRejected, "{e}");
        assert_eq!(c.recovery(), Some(want));
    }
    // A healthy connection has nothing to recover from.
    let (c, _) = connect(
        Arc::new(pki.client_config(Profile::Default)),
        Arc::new(pki.server_config(Profile::Default)),
        NAME,
    )
    .unwrap();
    assert_eq!(c.recovery(), None);
}

fn event_detail(r: &ironsocketlayer::report::SessionReport, id: &str) -> Option<u64> {
    r.events
        .iter()
        .find(|e| e.id == id)
        .map(|e| e.detail.parse().unwrap())
}

/// REQ-RPT-004: certificates close to expiry are reported on both sides,
/// for the peer's and this endpoint's own, with the seconds left; a
/// narrower window, or none, reports nothing.
#[test]
fn certificates_close_to_expiry_are_reported() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME); // certificates live one day
    let mutual = |window: u64| {
        let mut cc = pki
            .client_config(Profile::Default)
            .with_identity(pki.client_identity(KeyKind::EcdsaP256, "agent"));
        cc.common.expiry_warning = window;
        let mut sc = pki
            .server_config(Profile::Default)
            .with_client_auth(ClientAuth::Required(PeerVerification::Roots(pki.roots())));
        sc.common.expiry_warning = window;
        connect(Arc::new(cc), Arc::new(sc), NAME).unwrap()
    };
    let (c, s) = mutual(14 * 86_400);
    for r in [c.report(), s.report()] {
        for id in [
            "event:peer-certificate-expiring",
            "event:local-certificate-expiring",
        ] {
            let left = event_detail(r, id).unwrap_or_else(|| panic!("{id}: {}", r.to_json()));
            assert!((86_000..=86_400).contains(&left), "{id}: {left}");
        }
        assert!(r.local_not_after.is_some());
        assert!(r.to_json().contains("\"localNotAfter\":"));
    }
    for window in [3_600, 0] {
        let (c, s) = mutual(window);
        for r in [c.report(), s.report()] {
            assert!(
                !r.events
                    .iter()
                    .any(|e| e.id.ends_with("certificate-expiring")),
                "window {window}: {}",
                r.to_json()
            );
            assert!(r.local_not_after.is_some());
        }
    }
}

/// REQ-RPT-004: a certificate first sent after the handshake, to answer a
/// post-handshake request, is checked then.
#[test]
fn a_post_handshake_certificate_is_checked_for_expiry() {
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let mut cc = pki
        .client_config(Profile::Default)
        .with_identity(pki.client_identity(KeyKind::EcdsaP256, "agent"));
    cc.post_handshake_auth = true;
    let sc = pki
        .server_config(Profile::Default)
        .with_client_auth(ClientAuth::OnDemand(PeerVerification::Roots(pki.roots())));
    let (mut c, mut s) = connect(Arc::new(cc), Arc::new(sc), NAME).unwrap();
    assert!(c.report().local_not_after.is_none());
    s.request_client_auth().unwrap();
    for _ in 0..3 {
        let _ = c.read_tls(&s.take_tls());
        let _ = s.read_tls(&c.take_tls());
    }
    assert!(c.report().local_not_after.is_some());
    assert!(event_detail(c.report(), "event:local-certificate-expiring").is_some());
    // The server checks the certificate it has just been shown.
    assert!(s.report().has(Property::MutualAuthentication));
    assert!(event_detail(s.report(), "event:peer-certificate-expiring").is_some());
}

/// REQ-CONN-015: both ends of a connection share one channel binding, it is
/// RFC 9266's exporter, no other connection has it, and there is none
/// before the handshake completes; in the QUIC and fixed engines too.
#[test]
fn channel_binding_is_shared_unique_and_late() {
    use ironsocketlayer::conn::CHANNEL_BINDING_LABEL;
    let pki = Pki::new(KeyKind::EcdsaP256, NAME);
    let cc = Arc::new(pki.client_config(Profile::Default));
    let sc = Arc::new(pki.server_config(Profile::Default));
    let early = Connection::client(cc.clone(), NAME).unwrap();
    assert_eq!(
        early.channel_binding().unwrap_err().kind(),
        ErrorKind::InvalidState
    );
    let (c, s) = connect(cc.clone(), sc.clone(), NAME).unwrap();
    let cb = c.channel_binding().unwrap();
    assert_eq!(cb, s.channel_binding().unwrap());
    let mut raw = [0u8; 32];
    c.export_keying_material(CHANNEL_BINDING_LABEL, b"", &mut raw)
        .unwrap();
    assert_eq!(cb, raw);
    assert_eq!(CHANNEL_BINDING_LABEL, b"EXPORTER-Channel-Binding");
    let (c2, _) = connect(cc.clone(), sc.clone(), NAME).unwrap();
    assert_ne!(cb, c2.channel_binding().unwrap());

    // The fixed engine against the owned one.
    let mut fc = pki.client_config(Profile::Default);
    fc.tickets = None;
    fc.common.groups = vec![NamedGroup::X25519MlKem768];
    fc.ech_grease = false;
    let mut b = Buffers::new();
    let mut rng = ic_drbg::Rng::from_os().unwrap();
    let mut f =
        fixed::Connection::client(&fc, NAME, &mut rng, b.storage(), fixed::Limits::default())
            .unwrap();
    assert_eq!(
        f.channel_binding().unwrap_err().kind(),
        ErrorKind::InvalidState
    );
    let mut s = Connection::server(sc).unwrap();
    for _ in 0..4 {
        let n = f.outgoing().len();
        if n > 0 {
            s.read_tls(f.outgoing()).unwrap();
            f.consume_outgoing(n).unwrap();
        }
        let out = s.take_tls();
        if !out.is_empty() {
            f.receive(&out).unwrap();
        }
    }
    assert_eq!(f.channel_binding().unwrap(), s.channel_binding().unwrap());
}
