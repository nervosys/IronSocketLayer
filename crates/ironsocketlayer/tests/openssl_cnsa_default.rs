//! The default profile (CNSA first, post-quantum fallback; owner decision D5)
//! against OpenSSL 3.5 or later, in both directions:
//!
//! * a peer offering SecP384r1MLKEM1024 gets it (code point 0x11ED);
//! * a peer offering only X25519MLKEM768 gets the fallback, and the session
//!   report says CNSA 2.0 was not reached, why, and what the peer can do;
//! * a server offering only X25519 is reached by our client (owner amendment
//!   D5a) and the session is flagged not quantum-safe; a client offering only
//!   X25519 is refused by our server.
//!
//! Ignored by default because it needs `openssl` on PATH:
//! `cargo test -p ironsocketlayer --test openssl_cnsa_default -- --ignored --test-threads=1`.
#![cfg(not(ic_approved_only))]

mod common;
mod openssl_support;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use common::Pki;
use ironsocketlayer::config::{ClientConfig, Profile};
use ironsocketlayer::crypto::sign::KeyKind;
use ironsocketlayer::enums::{CipherSuite, NamedGroup};
use ironsocketlayer::report::SessionReport;
use ironsocketlayer::stream::TlsStream;
use ironsocketlayer::x509::RootStore;
use openssl_support::*;

/// How the peer is restricted, as OpenSSL names it.
const BOTH: &str = "SecP384r1MLKEM1024:X25519MLKEM768";
const FALLBACK_ONLY: &str = "X25519MLKEM768";
const CLASSICAL_ONLY: &str = "X25519";

/// Our default client against `openssl s_server -groups <groups>`: the
/// report on success, the error text on refusal.
fn client_against(groups: &str, name: &str) -> Result<SessionReport, String> {
    let dir = workdir(name);
    openssl_identity(
        &dir,
        &[
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-sha384",
        ],
    );
    let cert = pem_to_der(&std::fs::read_to_string(dir.join("cert.pem")).unwrap());
    let mut roots = RootStore::new();
    roots.add_der(&cert).unwrap();
    let cfg = ClientConfig::new(Profile::Default, roots).unwrap();

    let port = free_port();
    let mut server = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &port.to_string(),
            "-key",
            "key.pem",
            "-cert",
            "cert.pem",
            "-tls1_3",
            "-groups",
            groups,
            "-www",
            "-naccept",
            "1",
        ])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let result =
        TlsStream::connect(connect_retry(port), Arc::new(cfg), "server.test").map(|mut tls| {
            tls.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
            let mut body = Vec::new();
            let _ = tls.read_to_end(&mut body);
            assert!(String::from_utf8_lossy(&body).starts_with("HTTP/1.0 200"));
            tls.report().clone()
        });
    let _ = server.kill();
    let _ = server.wait();
    result.map_err(|e| e.to_string())
}

/// `openssl s_client -groups <groups>` against our default server: our
/// server's report on success, its error on refusal, and what OpenSSL said.
fn server_against(groups: &str, name: &str) -> (Result<SessionReport, String>, String) {
    let pki = Pki::with_kinds(KeyKind::EcdsaP384, KeyKind::EcdsaP384, "server.test");
    let dir = workdir(name);
    std::fs::write(dir.join("ca.pem"), der_to_pem(&pki.ca_cert)).unwrap();
    let sc = Arc::new(pki.server_config(Profile::Default));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut tls = TlsStream::accept(sock, sc).map_err(|e| e.to_string())?;
        let mut line = [0u8; 64];
        let n = tls.read(&mut line).map_err(|e| e.to_string())?;
        tls.write_all(&line[..n]).map_err(|e| e.to_string())?;
        let _ = tls.close();
        Ok::<_, String>(tls.report().clone())
    });
    let text = s_client(&dir, port, groups, &[]);
    (h.join().unwrap(), text)
}

#[test]
#[ignore = "needs openssl 3.5+ on PATH"]
fn our_default_client_against_openssl_servers() {
    // 1. A server offering SecP384r1MLKEM1024 (and the fallback): the CNSA
    //    hybrid, and CNSA 2.0 reached.
    let r = client_against(BOTH, "dc-both").expect("a server offering the CNSA hybrid");
    assert_eq!(r.group, Some(NamedGroup::SecP384r1MlKem1024));
    assert_eq!(r.group.map(|g| g.to_wire()), Some(0x11ED));
    assert_eq!(r.suite, Some(CipherSuite::TlsAes256GcmSha384));
    let d = r.cnsa_diagnostic().unwrap();
    assert!(d.reached, "{}", r.to_json());
    assert!(d.reasons.is_empty() && d.classical_acceptances.is_empty());
    assert!(r.to_json().contains(r#""cnsa2Reached":true"#));

    // 2. A server offering only X25519MLKEM768: the fallback, accepted,
    //    reported, with the recommendation.
    let r = client_against(FALLBACK_ONLY, "dc-fallback").expect("a server with the fallback");
    assert_eq!(r.group, Some(NamedGroup::X25519MlKem768));
    assert!(!r.hello_retry, "the second key share saves a round trip");
    let d = r.cnsa_diagnostic().unwrap();
    assert!(!d.reached);
    assert!(d.reasons.join(" ").contains("group:x25519mlkem768"));
    assert!(d
        .recommendations
        .join(" ")
        .contains("the peer can enable SecP384r1MLKEM1024 (RFC 10024), as IronSocketLayer does"));
    let json = r.to_json();
    assert!(json.contains(r#""cnsa2Reached":false"#), "{json}");

    // 3. A server offering only X25519: reached (owner amendment D5a: a
    //    client may fall back to classical-only), and flagged not
    //    quantum-safe, with the recommendation.
    let r = client_against(CLASSICAL_ONLY, "dc-classical")
        .expect("a default client reaches an X25519-only server");
    assert_eq!(r.group, Some(NamedGroup::X25519));
    let d = r.cnsa_diagnostic().unwrap();
    assert!(!d.reached && !d.quantum_safe);
    assert!(d.reasons.join(" ").contains("NOT QUANTUM-SAFE"));
    assert!(d.recommendations.join(" ").contains("SecP384r1MLKEM1024"));
    assert!(r.to_json().contains(r#""quantumSafe":false"#));
}

#[test]
#[ignore = "needs openssl 3.5+ on PATH"]
fn openssl_clients_against_our_default_server() {
    // 1. A client offering SecP384r1MLKEM1024 (and the fallback).
    let (r, text) = server_against(BOTH, "ds-both");
    let r = r.unwrap_or_else(|e| panic!("our server: {e}\n{text}"));
    assert!(text.contains("Verification: OK"), "{text}");
    assert!(text.contains("SecP384r1MLKEM1024"), "{text}");
    assert_eq!(r.group, Some(NamedGroup::SecP384r1MlKem1024));
    assert!(r.cnsa_diagnostic().unwrap().reached, "{}", r.to_json());

    // 2. A client offering only X25519MLKEM768.
    let (r, text) = server_against(FALLBACK_ONLY, "ds-fallback");
    let r = r.unwrap_or_else(|e| panic!("our server: {e}\n{text}"));
    assert!(text.contains("X25519MLKEM768"), "{text}");
    assert_eq!(r.group, Some(NamedGroup::X25519MlKem768));
    let d = r.cnsa_diagnostic().unwrap();
    assert!(!d.reached);
    assert!(d.recommendations.join(" ").contains("SecP384r1MLKEM1024"));
    assert!(r.to_json().contains(r#""cnsa2Reached":false"#));

    // 3. A client offering only X25519: refused by our server, which stays
    //    post-quantum only.
    let (r, _) = server_against(CLASSICAL_ONLY, "ds-classical");
    let e = r.expect_err("a client offering only X25519 was accepted");
    assert!(
        e.contains("no key exchange group in common") || e.contains("group"),
        "{e}"
    );
}
