//! Intents and the selector: from what an agent is trying to do to a profile.
//!
//! The property that matters most is the one IronCrypto's selector has: never
//! substitute something the caller did not ask for. When no available profile
//! meets every stated requirement the answer is [`NoRecommendation`], with the
//! reason, and never the closest thing that is available.

use crate::profiles::{self, Profile, ProfileStatus};
use crate::types::{Constraint, Severity};

/// A deployment situation an agent can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intent {
    /// Stable identifier, `intent:` prefixed.
    pub id: &'static str,
    /// One sentence.
    pub summary: &'static str,
    /// The profile chosen when no policy flag says otherwise.
    pub profile: &'static str,
    /// Whether the intent inherently needs mutual authentication.
    pub mutual_auth: bool,
    /// Whether the intent inherently needs FIPS.
    pub fips: bool,
    /// Whether the intent inherently needs post-quantum key exchange.
    pub post_quantum: bool,
    /// Whether the transport is QUIC rather than TCP.
    pub quic: bool,
    /// ALPN protocols to configure, most preferred first.
    pub alpn: &'static [&'static str],
    /// Settings an agent must configure beyond the profile.
    pub settings: &'static [&'static str],
    /// Rules for this situation.
    pub constraints: &'static [Constraint],
}

const fn rule(
    id: &'static str,
    requirement: &'static str,
    consequence: &'static str,
    severity: Severity,
) -> Constraint {
    Constraint {
        id,
        requirement,
        consequence,
        severity,
    }
}

const VERIFY_NAME: Constraint = rule(
    "verify-server-name",
    "Always pass the server's DNS name and let IronSocketLayer verify the certificate against it; never install a verifier that accepts everything.",
    "Without name verification any holder of any certificate from a trusted CA can impersonate the server.",
    Severity::Critical,
);
const PIN_ROOTS: Constraint = rule(
    "private-trust-anchor",
    "Trust only the private CA that issues agent identities, not the public web roots.",
    "Public roots let any web CA mint an identity your agents accept.",
    Severity::Critical,
);
const AUTHZ: Constraint = rule(
    "authorize-after-authenticate",
    "Map the authenticated peer certificate to an identity and authorise each request against it.",
    "mTLS proves who the peer is, not what it may do.",
    Severity::Serious,
);
const CLOSE: Constraint = rule(
    "send-close-notify",
    "Close with close_notify and treat an unannounced end of stream as truncation.",
    "A response cut short can look complete to the application.",
    Severity::Serious,
);
const NO_FALLBACK: Constraint = rule(
    "no-downgrade-on-failure",
    "On handshake failure report the error; do not retry with a weaker profile.",
    "Automatic fallback is the downgrade attack.",
    Severity::Critical,
);

/// Every intent.
pub static INTENTS: &[Intent] = &[
    Intent { id: "intent:https-client", summary: "Call HTTPS APIs on the public Internet.", profile: "profile:default", mutual_auth: false, fips: false, post_quantum: false, quic: false, alpn: &["h2", "http/1.1"], settings: &["Load the platform or a curated root store.", "Set the server name."], constraints: &[VERIFY_NAME, CLOSE, NO_FALLBACK] },
    Intent { id: "intent:api-server", summary: "Serve an HTTPS API to arbitrary clients.", profile: "profile:default", mutual_auth: false, fips: false, post_quantum: false, quic: false, alpn: &["h2", "http/1.1"], settings: &["Configure a certificate chain and its private key.", "Rotate certificates before expiry."], constraints: &[CLOSE] },
    Intent { id: "intent:agent-to-agent-mtls", summary: "Authenticated channel between autonomous agents, both sides holding identities from a private CA.", profile: "profile:post-quantum", mutual_auth: true, fips: false, post_quantum: true, quic: false, alpn: &["a2a/1"], settings: &["Issue each agent a short-lived certificate from a private CA.", "Configure client and server certificate verification against that CA only."], constraints: &[PIN_ROOTS, AUTHZ, NO_FALLBACK] },
    Intent { id: "intent:mcp-transport", summary: "Carry Model Context Protocol traffic (streamable HTTP) between an agent host and tool servers.", profile: "profile:post-quantum", mutual_auth: true, fips: false, post_quantum: true, quic: false, alpn: &["h2", "http/1.1"], settings: &["Authenticate tool servers by certificate; authenticate hosts by client certificate or by a token bound to the TLS session."], constraints: &[VERIFY_NAME, AUTHZ, CLOSE] },
    Intent { id: "intent:quic-client", summary: "HTTP/3 or other QUIC client.", profile: "profile:default", mutual_auth: false, fips: false, post_quantum: false, quic: true, alpn: &["h3"], settings: &["Supply QUIC transport parameters.", "Install per-level keys as the handshake yields them."], constraints: &[VERIFY_NAME, rule("amplification-budget", "Keep ClientHello within one Initial packet where possible; large hybrid key shares can need two.", "Servers may drop or delay a ClientHello split across packets.", Severity::Advisory)] },
    Intent { id: "intent:quic-server", summary: "HTTP/3 or other QUIC server.", profile: "profile:default", mutual_auth: false, fips: false, post_quantum: false, quic: true, alpn: &["h3"], settings: &["Supply QUIC transport parameters.", "Respect the 3x anti-amplification limit before address validation."], constraints: &[rule("cert-size", "Keep the certificate chain small (ECDSA over RSA or ML-DSA) so the server flight fits the amplification budget.", "Over-budget flights stall until the client's address is validated.", Severity::Advisory)] },
    Intent { id: "intent:fips-regulated", summary: "Deployment that must use FIPS 140-3 approved algorithms (FedRAMP, CMMC, healthcare, finance).", profile: "profile:fips-140-3", mutual_auth: false, fips: true, post_quantum: false, quic: false, alpn: &[], settings: &["Call ic_fips::initialize() and ic_fips::set_mode(Approved) at startup.", "Record that IronCrypto is not CMVP-validated in your compliance documentation."], constraints: &[NO_FALLBACK, rule("no-validation-claim", "Do not describe the deployment as using a FIPS-validated module.", "IronCrypto has no CMVP certificate; the claim would be false.", Severity::Critical)] },
    Intent { id: "intent:national-security-system", summary: "A National Security System, or a contract that requires CNSA algorithms: the exclusive hybrid profile, SecP384r1MLKEM1024 with AES-256-GCM-SHA384 and ECDSA P-384, FIPS-approved algorithms only, never a lattice algorithm alone.", profile: "profile:cnsa-2", mutual_auth: false, fips: true, post_quantum: true, quic: false, alpn: &[], settings: &["Call ironsocketlayer::policy::enable_fips() at startup.", "Provision ECDSA P-384 certificates for every endpoint and CA: the profile accepts no other signature or key, ML-DSA-87 alone included, until a composite ML-DSA-87 + ECDSA-P384 scheme has a TLS code point.", "Confirm that the peer supports SecP384r1MLKEM1024 (0x11ed); there is no fallback.", "Do not add to the profile: a suite, group or scheme outside it is refused at configuration (NSA CSA PP-26-4956 action 5). The profile is a stricter local policy built from CNSA 2.0 (ML-KEM-1024, AES-256, SHA-384) and CNSA 1.0 (P-384) algorithms, not CNSA 2.0 conformance by itself."], constraints: &[NO_FALLBACK, rule("no-validation-claim", "Do not describe the deployment as CNSA 2.0 validated or compliant, or as using a FIPS-validated module.", "IronCrypto has no CMVP certificate, and using an algorithm suite is not a validation.", Severity::Critical)] },
    Intent { id: "intent:harvest-now-decrypt-later", summary: "Traffic that must stay confidential after large quantum computers exist.", profile: "profile:post-quantum-hybrid", mutual_auth: false, fips: false, post_quantum: true, quic: false, alpn: &[], settings: &["Refuse classical-only sessions; do not accept a fallback to x25519.", "Hybrid groups only: SecP384r1MLKEM1024 is preferred and X25519MLKEM768 stays as the interoperability fallback; no lattice-only group is offered."], constraints: &[NO_FALLBACK] },
    Intent { id: "intent:avionics-dal-a", summary: "Safety-critical airborne software where DO-178C DAL-A objectives apply.", profile: "profile:dal-a", mutual_auth: true, fips: true, post_quantum: false, quic: false, alpn: &[], settings: &["Use the no_std build with a caller-supplied DRBG and clock.", "Provision device certificates at manufacture.", "Produce system-level DO-178C evidence; IronSocketLayer supplies requirement IDs and tests, not a certification."], constraints: &[NO_FALLBACK, rule("no-certification-claim", "Do not describe IronSocketLayer as DO-178C certified.", "Certification is granted to a system by an authority; no such certification exists.", Severity::Critical)] },
    Intent { id: "intent:embedded-constrained", summary: "Microcontroller or other memory-constrained device.", profile: "profile:cnsa-1", mutual_auth: true, fips: false, post_quantum: false, quic: false, alpn: &[], settings: &["Use the no_std build.", "Pre-provision a single device certificate and trust anchor."], constraints: &[rule("single-parameter-set", "Offer exactly one suite and one group.", "Every extra option costs code size and handshake bytes.", Severity::Advisory)] },
];

/// Look up an intent by id. The `intent:` prefix is optional.
pub fn intent(id: &str) -> Option<&'static Intent> {
    INTENTS
        .iter()
        .find(|i| i.id == id || i.id.strip_prefix("intent:") == Some(id))
}

/// Requirements the caller states on top of the intent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    /// Approved algorithms only, through the FIPS gate.
    pub require_fips: bool,
    /// Post-quantum key exchange only.
    pub require_post_quantum: bool,
    /// Both sides authenticate.
    pub require_mutual_auth: bool,
}

/// A profile that was considered and not chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rejected {
    /// The profile.
    pub id: &'static str,
    /// Why not.
    pub reason: &'static str,
}

/// A choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    /// The intent it answers.
    pub intent: &'static Intent,
    /// The profile to use.
    pub profile: &'static Profile,
    /// Whether mutual authentication must be configured.
    pub mutual_auth: bool,
    /// Why this profile.
    pub rationale: &'static str,
    /// What else was considered.
    pub rejected: alloc::vec::Vec<Rejected>,
    /// Rules to honour: the intent's.
    pub constraints: &'static [Constraint],
}

/// Why there is no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoRecommendation {
    /// The intent id is not known.
    UnknownIntent,
    /// The right profile exists but is not implemented in this build. Do not
    /// substitute.
    Unavailable {
        /// The profile that would be correct.
        profile: &'static str,
        /// Why it cannot be used.
        reason: &'static str,
    },
    /// No profile satisfies every requirement at once.
    Impossible {
        /// Which requirements conflict.
        reason: &'static str,
    },
}

impl NoRecommendation {
    /// Stable identifier.
    pub const fn id(&self) -> &'static str {
        match self {
            Self::UnknownIntent => "unknown-intent",
            Self::Unavailable { .. } => "unavailable",
            Self::Impossible { .. } => "impossible",
        }
    }
}

fn meets(p: &Profile, fips: bool, pq: bool) -> bool {
    (!fips || p.fips_gate) && (!pq || p.post_quantum_required || pq_first(p))
}

/// A profile whose first-choice group is post-quantum satisfies a PQ
/// requirement only if every group is PQ; `profile:fips-140-3` is not, so
/// this is strict.
fn pq_first(p: &Profile) -> bool {
    p.groups.iter().all(|g| {
        matches!(
            *g,
            "group:x25519mlkem768"
                | "group:secp256r1mlkem768"
                | "group:mlkem768"
                | "group:mlkem1024"
                | "group:secp384r1mlkem1024"
        )
    })
}

/// Recommend a profile for `intent_id` under `policy`.
///
/// Never returns a profile that fails a stated requirement, and never returns
/// an unavailable one.
pub fn recommend(intent_id: &str, policy: &Policy) -> Result<Recommendation, NoRecommendation> {
    let it = intent(intent_id).ok_or(NoRecommendation::UnknownIntent)?;
    let fips = policy.require_fips || it.fips;
    let pq = policy.require_post_quantum || it.post_quantum;
    let mutual = policy.require_mutual_auth || it.mutual_auth;

    let base = profiles::get(it.profile).ok_or(NoRecommendation::UnknownIntent)?;
    let chosen: &'static Profile;
    let rationale: &'static str;

    if meets(base, fips, pq) {
        chosen = base;
        rationale = base.rationale;
    } else if fips && pq {
        // The only approved profile whose every group is post-quantum is
        // the national-security one; profile:fips-140-3 also accepts
        // classical groups.
        chosen = profiles::get("profile:cnsa-2").ok_or(NoRecommendation::UnknownIntent)?;
        rationale = "FIPS and post-quantum-only together need an approved profile whose every group is post-quantum. Only profile:cnsa-2 is (SecP384r1MLKEM1024, AES-256-GCM-SHA384, ECDSA P-384); profile:fips-140-3 also accepts classical groups. The peer must present a P-384 certificate chain.";
    } else if fips {
        chosen = profiles::get("profile:fips-140-3").ok_or(NoRecommendation::UnknownIntent)?;
        rationale = "A FIPS requirement was stated, so the intent's usual profile is replaced by profile:fips-140-3, which offers approved algorithms only.";
    } else {
        chosen = profiles::get("profile:post-quantum").ok_or(NoRecommendation::UnknownIntent)?;
        rationale = "A post-quantum requirement was stated, so only hybrid groups are offered.";
    }
    if chosen.status == ProfileStatus::Unavailable {
        return Err(NoRecommendation::Unavailable {
            profile: chosen.id,
            reason: chosen.status_reason,
        });
    }
    if chosen.id == "profile:dal-a" && !mutual {
        return Err(NoRecommendation::Impossible {
            reason: "profile:dal-a requires mutual authentication.",
        });
    }

    let mut rejected = alloc::vec::Vec::new();
    for p in profiles::PROFILES {
        if p.id == chosen.id {
            continue;
        }
        let reason = if p.status == ProfileStatus::Unavailable {
            p.status_reason
        } else if fips && !p.fips_gate {
            "Admits algorithms that are not FIPS-approved."
        } else if pq && !pq_first(p) {
            "Accepts classical-only key exchange."
        } else if p.id == "profile:compat" {
            "The explicit way back to the pre-D5 default: classical groups and AES-128 kept. A downgrade; chosen only for a peer that offers no post-quantum hybrid, and only with the user's say-so."
        } else if p.id == "profile:dal-a" {
            "Narrower than needed: a single parameter set chosen to reduce certification scope, which costs interoperability."
        } else if p.id == "profile:cnsa-1" {
            "Classical only and a single parameter set; chosen only where CNSA 1.0 is mandated."
        } else if p.id == "profile:cnsa-2" {
            "A single exclusive parameter set (SecP384r1MLKEM1024, AES-256, ECDSA P-384) that needs P-384 certificates on the peer; chosen for a National Security System, or where FIPS and post-quantum-only are both required."
        } else {
            "Meets the requirements but is less suited to this intent than the chosen profile."
        };
        rejected.push(Rejected { id: p.id, reason });
    }

    Ok(Recommendation {
        intent: it,
        profile: chosen,
        mutual_auth: mutual || chosen.mutual_auth_required,
        rationale,
        rejected,
        constraints: it.constraints,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_intent_names_a_profile() {
        for i in INTENTS {
            assert!(profiles::get(i.profile).is_some(), "{}", i.id);
            assert!(i.id.starts_with("intent:"));
        }
    }

    #[test]
    fn a_requirement_is_never_dropped() {
        for i in INTENTS {
            for fips in [false, true] {
                for pq in [false, true] {
                    let pol = Policy {
                        require_fips: fips,
                        require_post_quantum: pq,
                        require_mutual_auth: false,
                    };
                    if let Ok(r) = recommend(i.id, &pol) {
                        assert_eq!(r.profile.status, ProfileStatus::Available);
                        if fips || i.fips {
                            assert!(r.profile.fips_gate, "{} fips", i.id);
                        }
                        if pq || i.post_quantum {
                            assert!(pq_first(r.profile), "{} pq", i.id);
                        }
                    }
                }
            }
        }
    }

    /// Long-lived confidentiality gets the strict hybrid profile, not a
    /// lattice-only group (the 2026-11-30 module-lattice result: Anthropic's
    /// lattice paper, see SECURITY.md; CIRG recommends hybrids). Under
    /// `--cfg ic_approved_only` that profile is unavailable, and the answer
    /// is a refusal naming it, never a substitute.
    #[test]
    fn harvest_now_decrypt_later_gets_the_strict_hybrid_profile() {
        let r = recommend("intent:harvest-now-decrypt-later", &Policy::default());
        if cfg!(ic_approved_only) {
            assert!(
                matches!(
                    r,
                    Err(NoRecommendation::Unavailable {
                        profile: "profile:post-quantum-hybrid",
                        ..
                    })
                ),
                "{r:?}"
            );
            return;
        }
        let r = r.unwrap();
        assert_eq!(r.profile.id, "profile:post-quantum-hybrid");
        assert!(r
            .profile
            .groups
            .iter()
            .all(|g| g.contains("mlkem") && !g.starts_with("group:mlkem")));
        assert_eq!(r.profile.groups[0], "group:secp384r1mlkem1024");
    }

    /// An agent asked for a National Security System gets the hybrid
    /// national-security profile by name, with the certificate and FIPS
    /// steps it must take, and nothing lattice-alone (owner decision D1).
    #[test]
    fn national_security_systems_get_the_hybrid_profile() {
        let r = recommend("intent:national-security-system", &Policy::default()).unwrap();
        assert_eq!(r.profile.id, "profile:cnsa-2");
        assert_eq!(r.profile.groups, ["group:secp384r1mlkem1024"]);
        assert_eq!(r.profile.suites, ["suite:tls-aes-256-gcm-sha384"]);
        assert_eq!(r.profile.sigschemes, ["sigscheme:ecdsa-secp384r1-sha384"]);
        assert!(r.intent.settings.iter().any(|s| s.contains("P-384")));
    }

    /// No intent, under any policy, reaches a profile that offers a
    /// lattice-only group or rests authentication on ML-DSA alone (rule
    /// `no-lattice-alone`). Profiles that list ML-DSA among classical
    /// schemes are general-purpose and accept what the peer has; the
    /// national-security profile accepts no ML-DSA at all.
    #[test]
    fn no_intent_reaches_a_lattice_alone_profile() {
        for p in profiles::PROFILES {
            assert!(
                !p.groups.iter().any(|g| g.starts_with("group:mlkem")),
                "{} offers a lattice-only group",
                p.id
            );
            assert!(
                !p.sigschemes.iter().all(|s| s.contains("mldsa")),
                "{} authenticates with ML-DSA alone",
                p.id
            );
        }
        for i in INTENTS {
            for fips in [false, true] {
                for pq in [false, true] {
                    let pol = Policy {
                        require_fips: fips,
                        require_post_quantum: pq,
                        require_mutual_auth: false,
                    };
                    if let Ok(r) = recommend(i.id, &pol) {
                        assert!(
                            !r.profile
                                .groups
                                .iter()
                                .any(|g| g.starts_with("group:mlkem")),
                            "{} reaches {}",
                            i.id,
                            r.profile.id
                        );
                        if r.profile.id == "profile:cnsa-2" {
                            assert!(!r.profile.sigschemes.iter().any(|s| s.contains("mldsa")));
                        }
                    }
                }
            }
        }
    }

    /// FIPS and post-quantum-only together are met only by the
    /// national-security profile; nothing weaker is offered in its place.
    #[test]
    fn fips_and_post_quantum_together_recommends_cnsa2() {
        let pol = Policy {
            require_fips: true,
            require_post_quantum: true,
            require_mutual_auth: false,
        };
        let r = recommend("intent:https-client", &pol).unwrap();
        assert_eq!(r.profile.id, "profile:cnsa-2");
        assert!(r.profile.fips_gate && pq_first(r.profile));
    }

    #[test]
    fn unknown_intent() {
        assert_eq!(
            recommend("intent:nope", &Policy::default()).unwrap_err(),
            NoRecommendation::UnknownIntent
        );
        // The prefix may be left off. With a FIPS policy, so that the
        // profile exists in a build with `--cfg ic_approved_only` too.
        let fips = Policy {
            require_fips: true,
            ..Policy::default()
        };
        assert!(recommend("https-client", &fips).is_ok());
    }
}
