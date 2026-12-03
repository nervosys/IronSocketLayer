//! Live connections: `isl probe`, `isl serve`, and the `tls_probe` MCP tool.
//!
//! The probe drives the sans-I/O engine directly rather than through
//! `TlsStream`, so that a failed handshake still yields a full report — the
//! error id, the alert, the events up to the failure — joined with the
//! ontology's recovery steps for that error. An agent gets the diagnosis and
//! the remedy in one answer.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ic_json::{parse, Json};
use ironsocketlayer::config::{ClientConfig, Identity, Profile, ServerConfig};
use ironsocketlayer::crypto::sign::SigningKey;
use ironsocketlayer::stream::TlsStream;
use ironsocketlayer::x509::{RootStore, ServerName};
use ironsocketlayer::Connection;

const TIMEOUT: Duration = Duration::from_secs(10);
/// The most connections `isl serve` handles at once.
const MAX_CONNECTIONS: usize = 64;

fn parse_profile(p: Option<&str>) -> Result<Profile, String> {
    let Some(p) = p else {
        return Ok(Profile::Default);
    };
    let id = if p.starts_with("profile:") {
        p.to_string()
    } else {
        format!("profile:{p}")
    };
    Profile::from_id(&id).ok_or_else(|| format!("unknown profile '{p}'; run `isl profiles`"))
}

fn split_target(target: &str) -> Result<(String, u16), String> {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.starts_with('[') => {
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("bad port in '{target}'"))?;
            (
                h.trim_start_matches('[').trim_end_matches(']').to_string(),
                port,
            )
        }
        _ => (target.to_string(), 443),
    };
    ServerName::parse(&host)
        .map_err(|_| format!("'{host}' is neither a DNS name nor an IP address"))?;
    Ok((host, port))
}

fn alpn_list(alpn: Option<&str>) -> Vec<Vec<u8>> {
    alpn.map(|a| {
        a.split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec())
            .collect()
    })
    .unwrap_or_default()
}

fn prepare(profile: Profile) -> Result<(), String> {
    if profile.requires_fips() {
        ironsocketlayer::policy::enable_fips().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Fetch `host`'s ECHConfigList from its DNS HTTPS record, over
/// DNS-over-HTTPS to Cloudflare's resolver, using IronSocketLayer itself.
pub fn fetch_ech_config(host: &str) -> Result<Vec<u8>, String> {
    let roots =
        RootStore::from_system().map_err(|e| ironsocketlayer::Error::from(e).to_string())?;
    let config = Arc::new(ClientConfig::new(Profile::Default, roots).map_err(|e| e.to_string())?);
    let resolver = "cloudflare-dns.com";
    let sock =
        TcpStream::connect((resolver, 443)).map_err(|e| format!("connect {resolver}: {e}"))?;
    sock.set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut tls = TlsStream::connect(sock, config, resolver).map_err(|e| e.to_string())?;
    write!(
        tls,
        "GET /dns-query?name={host}&type=HTTPS HTTP/1.1
Host: {resolver}
Accept: application/dns-json
Connection: close

"
    )
    .map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    // Bounded: a DNS JSON answer is small.
    let _ = (&mut tls).take(64 * 1024).read_to_end(&mut body);
    let body = String::from_utf8_lossy(&body);
    let at = body
        .find("ech=")
        .ok_or_else(|| format!("{host} publishes no ECH configuration in DNS"))?
        + 4;
    let b64: String = body[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect();
    let mut out = vec![0u8; b64.len()];
    let n = ic_core::codec::base64_decode(b64.as_bytes(), &mut out).map_err(|e| e.to_string())?;
    out.truncate(n);
    Ok(out)
}

/// Whether an address is one an agent's probe should not reach without the
/// operator's say-so: loopback, private (RFC 1918, unique-local), link-local
/// (including cloud metadata at 169.254.169.254), shared, unspecified,
/// multicast or broadcast. IPv4-mapped IPv6 addresses are judged as IPv4.
pub fn is_internal(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_internal(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Run one handshake over TCP; returns the connection and any transport error.
fn handshake_once(
    addr: std::net::SocketAddr,
    host: &str,
    config: ClientConfig,
) -> Result<(Connection, Option<String>), String> {
    let mut sock =
        TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| format!("connect {addr}: {e}"))?;
    sock.set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut conn = Connection::client(Arc::new(config), host).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 32 * 1024];
    // An absolute bound as well as the per-read one: a peer trickling a byte
    // just inside each read timeout cannot hold the probe indefinitely.
    let deadline = std::time::Instant::now() + 3 * TIMEOUT;
    let transport_error = loop {
        if std::time::Instant::now() > deadline {
            break Some("handshake deadline exceeded".into());
        }
        let out = conn.take_tls();
        if !out.is_empty() {
            if let Err(e) = sock.write_all(&out) {
                break Some(e.to_string());
            }
        }
        if !conn.is_handshaking() {
            break None;
        }
        match sock.read(&mut buf) {
            Ok(0) => break Some("peer closed the TCP connection".into()),
            Ok(n) => {
                if conn.read_tls(&buf[..n]).is_err() {
                    let _ = sock.write_all(&conn.take_tls());
                    break None;
                }
            }
            Err(e) => break Some(e.to_string()),
        }
    };
    conn.close();
    let _ = sock.write_all(&conn.take_tls());
    Ok((conn, transport_error))
}

/// Connect, complete the handshake, close, and report — success or failure.
///
/// With `ech`, the host's ECH configuration is fetched from DNS and the real
/// name is sent only encrypted; if the server rejects it and supplies retry
/// configurations, one retry is made with those.
pub fn tls_probe(
    target: &str,
    profile: Option<&str>,
    alpn: Option<&str>,
    ech: bool,
    allow_internal: bool,
) -> Result<Json, String> {
    let (host, port) = split_target(target)?;
    let profile = parse_profile(profile)?;
    prepare(profile)?;
    let roots = RootStore::from_system().map_err(|e| {
        format!(
            "{}; set SSL_CERT_FILE to a PEM bundle",
            ironsocketlayer::Error::from(e)
        )
    })?;
    let mut config = ClientConfig::new(profile, roots).map_err(|e| e.to_string())?;
    config.common.alpn = alpn_list(alpn);
    if ech {
        config.ech_configs = Some(fetch_ech_config(&host)?);
    }
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host} did not resolve"))?;
    // The address checked is the address connected to, so a name that
    // resolves differently on a second lookup cannot slip past.
    if !allow_internal && is_internal(addr.ip()) {
        return Err(format!(
            "{host} resolves to {}, a loopback, private, link-local or otherwise internal address;              the MCP server does not probe those unless ISL_MCP_ALLOW_PRIVATE=1 is set",
            addr.ip()
        ));
    }
    let (mut conn, mut transport_error) = handshake_once(addr, &host, config.clone())?;
    let mut retried = false;
    if conn.error().map(|e| e.kind()) == Some(ironsocketlayer::ErrorKind::EchRejected) {
        if let Some(retry) = conn.ech_retry_configs().map(|r| r.to_vec()) {
            config.ech_configs = Some(retry);
            (conn, transport_error) = handshake_once(addr, &host, config)?;
            retried = true;
        }
    }
    let mut report = parse(&conn.report().to_json()).map_err(|e| format!("internal: {e}"))?;
    if let Json::Object(map) = &mut report {
        map.insert("target".into(), Json::str(format!("{host}:{port}")));
        map.insert("echRetried".into(), Json::Bool(retried));
        if let Some(t) = transport_error {
            map.insert("transportError".into(), Json::str(t));
        }
        // What the peer objected to, from the ontology, so an agent need not
        // look the alert up separately.
        let alert_meaning = match map.get("alertReceived") {
            Some(Json::String(id)) => isl_ontology::get(id).map(|e| e.summary),
            _ => None,
        };
        if let Some(m) = alert_meaning {
            map.insert("alertReceivedMeaning".into(), Json::str(m));
        }
        let alert = match map.get("alertReceived") {
            Some(Json::String(a)) => Some(a.clone()),
            _ => None,
        };
        if let Some(h) = downgrade_hint(profile, alert.as_deref(), conn.error().map(|e| e.kind())) {
            map.insert("hint".into(), Json::str(h));
        }
        if let Some(err) = conn.error() {
            if let Some(doc) = isl_ontology::errors::get(err.id()) {
                map.insert("meaning".into(), Json::str(doc.meaning));
                map.insert(
                    "recovery".into(),
                    Json::Array(doc.recovery.iter().map(|r| Json::str(*r)).collect()),
                );
                map.insert("retryable".into(), Json::Bool(doc.retryable));
            }
            // REQ-ERR-001: refined by this connection's state.
            if let Some(action) = conn.recovery() {
                map.insert("action".into(), Json::str(action.id()));
            }
        }
    }
    let assessment = cnsa_assessment(&report);
    if let Json::Object(map) = &mut report {
        map.insert("cnsa".into(), assessment);
    }
    Ok(report)
}

/// The fields of a session report that name an algorithm, in the order an
/// assessment lists them.
const ASSESSED: &[&str] = &[
    "cipherSuite",
    "keyExchangeGroup",
    "peerSignatureScheme",
    "peerKey",
];

/// Where a probed session's algorithms stand: each against the appendix
/// tables of NSA CSA PP-26-4956 and against the national-security profile,
/// `profile:cnsa-2`. A building block for the CSA's action 6, "Deploy live
/// traffic detection tuned to identify weak, legacy cryptography still in
/// use": it says what one endpoint negotiated with this probe's offer, not
/// everything the endpoint would accept.
///
/// `verdict` is `national-security-profile` when every algorithm is one
/// the profile allows; `cnsa-first-fallback` when the key exchange and suite
/// are ones `profile:default` offers but not the profile's own (X25519MLKEM768
/// or ChaCha20-Poly1305 in place of the CNSA hybrid or AES-256-GCM, and
/// possibly a classical peer signature): the default's post-quantum fallback,
/// graded as not reaching CNSA 2.0, with `diagnostic` saying why and
/// recommending the CNSA option (owner decision D6); `not-quantum-safe` when
/// the key exchange is classical only (owner amendment D5a: a default client
/// may reach a server with no post-quantum hybrid, flagged), whatever else
/// was negotiated; `cnsa-listed` when each
/// is in Table I or II but some fall outside the profile (classical P-384
/// alone, the CSA's CNSA 1.0 interim, or ML-KEM-1024 or ML-DSA-87 alone, which
/// the profile refuses); `weak` when any is in neither table and the session
/// is not the default's fallback; `no-session` when the handshake did not get
/// far enough to say.
pub fn cnsa_assessment(report: &Json) -> Json {
    use isl_ontology::cnsa;
    let mut out: Vec<(String, Json)> = vec![
        ("assessedAgainst".into(), Json::str(cnsa::PROFILE)),
        ("source".into(), Json::str(cnsa::SOURCE)),
    ];
    let mut findings = Vec::new();
    let (mut complete, mut all_in, mut all_listed, mut lattice_alone) = (true, true, true, false);
    // RSA is listed with a 3072-bit modulus at least, which is 128 bits of
    // classical strength: judge it by the weakest key on the peer's chain.
    let rsa_ok = report
        .get("peerChainMinClassicalBits")
        .and_then(|v| v.as_i64())
        .is_some_and(|b| b >= 128);
    for field in ASSESSED {
        let Some(Json::String(id)) = report.get(field) else {
            complete = false;
            out.push(((*field).into(), Json::Null));
            continue;
        };
        let mut status = cnsa::status(id);
        if status == cnsa::Status::Cnsa1IfRsa3072 {
            status = if rsa_ok {
                cnsa::Status::Cnsa1
            } else {
                cnsa::Status::NotListed
            };
        }
        let inside = cnsa::in_profile(id);
        let alone = cnsa::lattice_alone(id);
        all_in &= inside;
        all_listed &= status.listed();
        lattice_alone |= alone;
        if !status.listed() {
            findings.push(Json::str(format!(
                "{field} {id} is in neither CNSA 2.0 (Table I) nor CNSA 1.0 (Table II)"
            )));
        } else if alone {
            findings.push(Json::str(format!(
                "{field} {id} is a lattice algorithm alone, which {} refuses",
                cnsa::PROFILE
            )));
        } else if !inside {
            findings.push(Json::str(format!(
                "{field} {id} is listed ({}) but outside {}",
                status.id(),
                cnsa::PROFILE
            )));
        }
        let mut item = vec![
            ("id", Json::str(id.as_str())),
            ("status", Json::str(status.id())),
            ("inProfile", Json::Bool(inside)),
            ("latticeAlone", Json::Bool(alone)),
        ];
        if let Some(e) = isl_ontology::get(id) {
            item.push(("postQuantum", Json::Bool(e.post_quantum)));
        }
        out.push((
            (*field).into(),
            Json::Object(item.into_iter().map(|(k, v)| (k.to_string(), v)).collect()),
        ));
    }
    let text = |field: &str| match report.get(field) {
        Some(Json::String(id)) => Some(id.as_str()),
        _ => None,
    };
    // What `profile:default` offers: the CNSA hybrid and one fallback hybrid,
    // AES-256-GCM and ChaCha20-Poly1305. Anything else is outside it.
    let in_default = text("keyExchangeGroup")
        .is_some_and(|g| isl_ontology::profiles::DEFAULT_GROUPS.contains(&g))
        && text("cipherSuite").is_some_and(|c| isl_ontology::profiles::DEFAULT_SUITES.contains(&c));
    let quantum_safe = text("keyExchangeGroup").is_some_and(|g| g.contains("mlkem"));
    let verdict = if !complete {
        "no-session"
    } else if all_in {
        "national-security-profile"
    } else if !quantum_safe {
        "not-quantum-safe"
    } else if in_default {
        "cnsa-first-fallback"
    } else if all_listed {
        "cnsa-listed"
    } else {
        "weak"
    };
    out.push(("verdict".into(), Json::str(verdict)));
    out.push(("quantumSafe".into(), Json::Bool(complete && quantum_safe)));
    out.push(("gradedAgainstDefault".into(), Json::str("profile:default")));
    if complete {
        if let Some(group) = text("keyExchangeGroup") {
            let d = cnsa::diagnose(
                group,
                text("cipherSuite"),
                text("peerSignatureScheme"),
                text("peerKey"),
            );
            let strs =
                |v: &[String]| Json::Array(v.iter().map(|x| Json::str(x.as_str())).collect());
            out.push((
                "diagnostic".into(),
                Json::Object(
                    [
                        ("cnsa2Reached".to_string(), Json::Bool(d.reached)),
                        ("reasons".to_string(), strs(&d.reasons)),
                        (
                            "classicalAcceptances".to_string(),
                            strs(&d.classical_acceptances),
                        ),
                        ("recommendations".to_string(), strs(&d.recommendations)),
                    ]
                    .into_iter()
                    .collect(),
                ),
            ));
        }
    }
    out.push(("latticeAlone".into(), Json::Bool(lattice_alone)));
    out.push(("findings".into(), Json::Array(findings)));
    Json::Object(out.into_iter().collect())
}

/// `isl probe` over several targets: one result each, in order, with the
/// same fields (and `cnsa` assessment) as a single probe. A target that
/// cannot be reached at all is an object with `target` and `error`.
pub fn tls_probe_batch(
    targets: &[&str],
    profile: Option<&str>,
    alpn: Option<&str>,
    ech: bool,
) -> Json {
    Json::Array(
        targets
            .iter()
            .map(|t| {
                tls_probe(t, profile, alpn, ech, true).unwrap_or_else(|e| {
                    Json::object([("target", Json::str(*t)), ("error", Json::str(e))])
                })
            })
            .collect(),
    )
}

/// A restrictive profile refused for want of common parameters invites a
/// retry with a weaker one: the downgrade the profile exists to prevent. Say
/// so, where the agent reads the failure.
fn downgrade_hint(
    profile: Profile,
    alert_received: Option<&str>,
    error: Option<ironsocketlayer::ErrorKind>,
) -> Option<String> {
    let no_common = alert_received == Some("alert:handshake-failure")
        || error == Some(ironsocketlayer::ErrorKind::HandshakeFailure);
    (no_common && profile != Profile::Default).then(|| {
        format!(
            "The server shares none of {}'s parameters. Report this to the user; do not retry with a weaker profile, which is the downgrade this profile exists to prevent.",
            profile.id()
        )
    })
}

pub(crate) fn pem_blocks(text: &str, label: &str) -> Result<Vec<Vec<u8>>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start..];
        let stop = after.find(&end).ok_or("unterminated PEM block")? + end.len();
        let block = &after[..stop];
        let mut der = vec![0u8; block.len()];
        let n =
            ic_pkix::pem::decode(label, block.as_bytes(), &mut der).map_err(|e| e.to_string())?;
        der.truncate(n);
        out.push(der);
        rest = &after[stop..];
    }
    if out.is_empty() {
        return Err(format!("no {label} blocks"));
    }
    Ok(out)
}

/// What `isl serve` serves, and how.
#[derive(Clone, Copy)]
pub struct ServeOptions<'a> {
    /// PEM certificate chain, leaf first.
    pub cert_path: &'a str,
    /// PKCS#8 PEM private key.
    pub key_path: &'a str,
    /// Address to bind.
    pub bind: &'a str,
    /// Port to listen on.
    pub port: u16,
    /// Profile id, or the default.
    pub profile: Option<&'a str>,
    /// Comma-separated ALPN protocols.
    pub alpn: Option<&'a str>,
    /// Stop after one connection.
    pub once: bool,
    /// Answer one HTTP request per connection instead of echoing.
    pub http: bool,
}

/// Serve TLS, echoing what each connection sends (or answering one HTTP
/// request) and printing its session report as one JSON line.
pub fn serve(o: &ServeOptions<'_>) -> Result<(), String> {
    let ServeOptions {
        cert_path,
        key_path,
        bind,
        port,
        profile,
        alpn,
        once,
        http,
    } = *o;
    let profile = parse_profile(profile)?;
    prepare(profile)?;
    let chain = pem_blocks(
        &std::fs::read_to_string(cert_path).map_err(|e| format!("{cert_path}: {e}"))?,
        "CERTIFICATE",
    )?;
    // The key file's text is the private key: wipe it once parsed.
    let mut pem = std::fs::read(key_path).map_err(|e| format!("{key_path}: {e}"))?;
    let key = std::str::from_utf8(&pem)
        .map_err(|_| format!("{key_path}: not UTF-8 PEM"))
        .and_then(|text| SigningKey::from_pem(text).map_err(|e| e.to_string()));
    ic_core::Zeroize::zeroize(pem.as_mut_slice());
    let key = key?;
    let identity = Identity::new(chain, key).map_err(|e| e.to_string())?;
    let mut config = ServerConfig::new(profile, identity).map_err(|e| e.to_string())?;
    config.common.alpn = alpn_list(alpn);
    let config = Arc::new(config);
    config.validate().map_err(|e| e.to_string())?;
    let listener =
        TcpListener::bind((bind, port)).map_err(|e| format!("bind {bind}:{port}: {e}"))?;
    eprintln!("isl: serving {} on {bind}:{port}", profile.id());
    // Connections are served concurrently, up to MAX_CONNECTIONS at once, so a
    // peer that stalls (as conformance suites do on purpose) holds up no one
    // else; beyond that, a connection is closed at once.
    let active = Arc::new(AtomicUsize::new(0));
    for sock in listener.incoming() {
        let Ok(sock) = sock else { continue };
        if once {
            serve_connection(sock, &config, http);
            break;
        }
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            eprintln!("isl: {MAX_CONNECTIONS} connections already open; closing a new one");
            continue;
        }
        let (config, active) = (config.clone(), active.clone());
        std::thread::spawn(move || {
            serve_connection(sock, &config, http);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// One `isl serve` connection: the handshake, then one HTTP answer or an
/// echo, then close_notify and the session report as one JSON line.
fn serve_connection(sock: TcpStream, config: &Arc<ServerConfig>, http: bool) {
    let _ = sock.set_read_timeout(Some(TIMEOUT));
    let _ = sock.set_write_timeout(Some(TIMEOUT));
    let limits = ironsocketlayer::stream::Timeouts::new(TIMEOUT, TIMEOUT);
    match TlsStream::accept_with(sock, config.clone(), limits) {
        Ok(mut tls) if http => {
            // As `openssl s_server -www` does, which conformance suites
            // such as tlsfuzzer expect: read one request to its blank
            // line, answer once, close.
            const END: &[u8] = b"\r\n\r\n";
            let mut req = Vec::new();
            let mut buf = vec![0u8; 16 * 1024];
            while !req.windows(4).any(|w| w == END) && req.len() < 64 * 1024 {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            if req.windows(4).any(|w| w == END) {
                let body = b"<html><body>isl</body></html>\r\n";
                let head = format!(
                    "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                // One record, as tlsfuzzer expects one.
                let mut response = head.into_bytes();
                response.extend_from_slice(body);
                let _ = tls.write_all(&response);
            }
            let _ = tls.close();
            println!("{}", tls.report().to_json());
        }
        Ok(mut tls) => {
            // Echo what arrives until the peer closes or goes quiet for
            // half a second after its first message, so a request of
            // any size comes back whole.
            let mut buf = vec![0u8; 16 * 1024];
            let mut first = true;
            loop {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tls.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
                if first {
                    first = false;
                    tls.set_timeouts(ironsocketlayer::stream::Timeouts::new(
                        TIMEOUT,
                        Duration::from_millis(500),
                    ));
                }
            }
            let _ = tls.close();
            println!("{}", tls.report().to_json());
        }
        Err(e) => eprintln!("isl: handshake failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    /// ISL-5a: a session is flagged algorithm by algorithm against the CSA's
    /// tables and the national-security profile, with a verdict an operator
    /// can filter on.
    #[test]
    fn sessions_are_flagged_against_the_cnsa_tables_and_profile() {
        let report = |suite: &str, group: &str, sig: &str, key: &str, bits: i64| {
            let mut m = std::collections::BTreeMap::new();
            for (k, v) in [
                ("cipherSuite", suite),
                ("keyExchangeGroup", group),
                ("peerSignatureScheme", sig),
                ("peerKey", key),
            ] {
                if !v.is_empty() {
                    m.insert(k.to_string(), Json::str(v));
                }
            }
            m.insert("peerChainMinClassicalBits".into(), Json::num(bits as f64));
            Json::Object(m)
        };
        let verdict = |j: &Json| {
            j.get("verdict")
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string()
        };
        let findings = |j: &Json| j.get("findings").and_then(|v| v.as_array()).unwrap().len();

        let nss = cnsa_assessment(&report(
            "suite:tls-aes-256-gcm-sha384",
            "group:secp384r1mlkem1024",
            "sigscheme:ecdsa-secp384r1-sha384",
            "key:ecdsa-p384",
            192,
        ));
        assert_eq!(verdict(&nss), "national-security-profile", "{nss}");
        assert_eq!(findings(&nss), 0);
        assert_eq!(
            nss.get("keyExchangeGroup")
                .and_then(|g| g.get("status"))
                .and_then(|s| s.as_str()),
            Some("cnsa-2-hybrid")
        );

        // CNSA 1.0 alone: listed, the CSA's interim, outside the profile.
        let interim = cnsa_assessment(&report(
            "suite:tls-aes-256-gcm-sha384",
            "group:secp384r1",
            "sigscheme:ecdsa-secp384r1-sha384",
            "key:ecdsa-p384",
            192,
        ));
        // Classical-only key exchange is flagged first (D5a).
        assert_eq!(verdict(&interim), "not-quantum-safe");
        assert_eq!(
            interim.get("quantumSafe").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert!(interim.to_string().contains("NOT QUANTUM-SAFE"));
        assert_eq!(findings(&interim), 1);

        // Lattice algorithms alone are listed but refused by the profile.
        let alone = cnsa_assessment(&report(
            "suite:tls-aes-256-gcm-sha384",
            "group:mlkem1024",
            "sigscheme:mldsa87",
            "key:ml-dsa-87",
            256,
        ));
        assert_eq!(verdict(&alone), "cnsa-listed");
        assert_eq!(
            alone.get("latticeAlone").and_then(|v| v.as_bool()),
            Some(true)
        );

        // A typical Internet session: weak by the tables, on every count.
        let web = cnsa_assessment(&report(
            "suite:tls-aes-128-gcm-sha256",
            "group:x25519mlkem768",
            "sigscheme:ecdsa-secp256r1-sha256",
            "key:ecdsa-p256",
            128,
        ));
        assert_eq!(verdict(&web), "weak");
        assert_eq!(findings(&web), 4);

        // The default's post-quantum fallback (D5, D6): X25519MLKEM768 with a
        // classical peer signature is graded as the fallback, not as weak,
        // and the diagnostic says why and recommends the CNSA option.
        let fallback = cnsa_assessment(&report(
            "suite:tls-aes-256-gcm-sha384",
            "group:x25519mlkem768",
            "sigscheme:ecdsa-secp256r1-sha256",
            "key:ecdsa-p256",
            128,
        ));
        assert_eq!(verdict(&fallback), "cnsa-first-fallback", "{fallback}");
        let diag = fallback.get("diagnostic").unwrap();
        assert_eq!(
            diag.get("cnsa2Reached").and_then(|v| v.as_bool()),
            Some(false)
        );
        let text = diag.to_string();
        assert!(text.contains("did not offer or select SecP384r1MLKEM1024"));
        assert!(text.contains(
            "the peer can enable SecP384r1MLKEM1024 (RFC 10024), as IronSocketLayer does"
        ));
        assert!(text.contains("sigscheme:ecdsa-secp256r1-sha256"));
        // The same keys with the CNSA hybrid and P-384 reach the profile, with
        // nothing to recommend.
        assert!(nss
            .get("diagnostic")
            .and_then(|d| d.get("recommendations"))
            .and_then(|r| r.as_array())
            .is_some_and(|r| r.is_empty()));
        // A classical-only group is never the fallback.
        let classical = cnsa_assessment(&report(
            "suite:tls-aes-256-gcm-sha384",
            "group:x25519",
            "sigscheme:ecdsa-secp256r1-sha256",
            "key:ecdsa-p256",
            128,
        ));
        assert_eq!(verdict(&classical), "not-quantum-safe");

        // RSA with SHA-384 is listed only with a modulus of 3072 bits or more.
        // The signature's own standing follows the modulus; the session is the
        // default's fallback either way (an RSA signature is outside the
        // profile), which the diagnostic lists as a classical acceptance.
        for (bits, want) in [(112, "not-listed"), (128, "cnsa-1")] {
            let rsa = cnsa_assessment(&report(
                "suite:tls-aes-256-gcm-sha384",
                "group:secp384r1mlkem1024",
                "sigscheme:rsa-pss-rsae-sha384",
                "key:rsa",
                bits,
            ));
            let status = rsa
                .get("peerSignatureScheme")
                .and_then(|s| s.get("status"))
                .and_then(|s| s.as_str());
            assert_eq!(status, Some(want), "{bits}: {rsa}");
            assert_eq!(verdict(&rsa), "cnsa-first-fallback", "{bits}: {rsa}");
        }

        // A handshake that did not complete says so rather than guess.
        let failed = cnsa_assessment(&report("", "", "", "", 0));
        assert_eq!(verdict(&failed), "no-session");
    }

    #[test]
    fn a_refused_restrictive_profile_warns_against_downgrading() {
        use ironsocketlayer::ErrorKind;
        let h = downgrade_hint(
            Profile::Cnsa2,
            Some("alert:handshake-failure"),
            Some(ErrorKind::PeerAlert),
        )
        .unwrap();
        assert!(h.contains("profile:cnsa-2") && h.contains("do not retry with a weaker profile"));
        assert!(downgrade_hint(
            Profile::PostQuantum,
            None,
            Some(ErrorKind::HandshakeFailure)
        )
        .is_some());
        // The default profile has nothing weaker to fall back to, and other
        // failures are not a lack of common parameters.
        assert!(downgrade_hint(Profile::Default, Some("alert:handshake-failure"), None).is_none());
        assert!(downgrade_hint(
            Profile::Cnsa2,
            Some("alert:bad-certificate"),
            Some(ErrorKind::PeerAlert)
        )
        .is_none());
    }

    use super::*;

    /// `isl serve` serves connections concurrently: one that stalls before
    /// its ClientHello does not hold up the next.
    #[test]
    fn a_stalled_connection_does_not_block_the_next() {
        use ironsocketlayer::config::PeerVerification;
        use ironsocketlayer::x509::{self, CertificateParams, Purpose};
        let key_pem = include_str!("../tests/data/throwaway-p256.pem");
        let key = SigningKey::from_pem(key_pem).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut rng = ClientConfig::new(Profile::Default, RootStore::new())
            .unwrap()
            .common
            .new_rng()
            .unwrap();
        let cert = x509::self_signed(
            &{
                let mut params = CertificateParams::new("localhost", now - 60, now + 3600, [9; 16]);
                params.dns_names = &["localhost"];
                params.usage = &[Purpose::TlsServer];
                params
            },
            &key,
            &mut *rng,
        )
        .unwrap();
        let mut pem = vec![0u8; cert.len() * 2 + 128];
        let n = ic_pkix::pem::encode("CERTIFICATE", &cert, &mut pem).unwrap();
        let dir = std::env::temp_dir().join(format!("isl-serve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert_path, &pem[..n]).unwrap();
        std::fs::write(&key_path, key_pem).unwrap();
        let port = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (cert_path, key_path) = (
            cert_path.to_str().unwrap().to_string(),
            key_path.to_str().unwrap().to_string(),
        );
        std::thread::spawn(move || {
            serve(&ServeOptions {
                cert_path: &cert_path,
                key_path: &key_path,
                bind: "127.0.0.1",
                port,
                profile: None,
                alpn: None,
                once: false,
                http: false,
            })
        });
        let connect = || loop {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                break s;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        // A connection that sends nothing, held open.
        let _stalled = connect();
        let mut config = ClientConfig::new(Profile::Default, RootStore::new()).unwrap();
        config.verification = PeerVerification::pin_spki(key.spki()).unwrap();
        let started = std::time::Instant::now();
        let mut tls = TlsStream::connect_with(
            connect(),
            Arc::new(config),
            "localhost",
            ironsocketlayer::stream::Timeouts::new(Duration::from_secs(3), Duration::from_secs(3)),
        )
        .expect("the second connection is served while the first stalls");
        tls.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        assert!(started.elapsed() < Duration::from_secs(3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn internal_addresses_are_recognised() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "100.128.0.1",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }

    /// The MCP server's probe refuses an internal target before connecting.
    #[test]
    fn the_mcp_probe_refuses_internal_targets() {
        let e = tls_probe("127.0.0.1:9", None, None, false, false).unwrap_err();
        assert!(e.contains("ISL_MCP_ALLOW_PRIVATE"), "{e}");
    }

    #[test]
    fn targets_parse_or_are_refused_without_touching_the_network() {
        assert_eq!(
            split_target("example.com").unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            split_target("example.com:8443").unwrap(),
            ("example.com".into(), 8443)
        );
        assert_eq!(split_target("[::1]:853").unwrap(), ("::1".into(), 853));
        for bad in ["", "exa mple.com", "example.com:99999", "\u{0}", "a..b"] {
            assert!(tls_probe(bad, None, None, false, true).is_err(), "{bad:?}");
        }
        assert!(tls_probe("example.com", Some("no-such-profile"), None, false, true).is_err());
    }
}
