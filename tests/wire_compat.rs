//! The wire and signed forms are unchanged by the move from `chrono` to `SystemTime` and
//! `Rfc3339Timestamp`.
//!
//! Every fixture below was produced by dtg-credentials 0.18.0, which held its timestamps as
//! `chrono::DateTime<Utc>`, from the same inputs, key and creation time this file uses. The
//! inputs carry fractions of a second, which both versions drop. Ed25519 signing is
//! deterministic, so the proofs match byte for byte as well.
//!
//! The fixtures are in the v1 wire form. Building one afresh is pinned only without
//! `context-v3`, which adds a random `salt`; reading one is checked under every feature set
//! that signs.
#![cfg(feature = "affinidi-signing")]

use affinidi_secrets_resolver::secrets::Secret;
use dtg_credentials::{DTGCredential, IssuerScope, Rfc3339Timestamp};
use serde_json::Value;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Written by 0.18.0.
const VRC: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://registry.trustoverip.org/dtg/context/v1"],"type":["VerifiableCredential","DTGCredential","RelationshipCredential"],"id":"urn:uuid:vrc-1","issuer":"did:example:issuer","issuerScope":"pairwise","validFrom":"2025-12-11T00:00:00Z","validUntil":"2026-12-11T00:00:00Z","credentialSubject":{"id":"did:example:subject"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-12-11T08:30:15Z","verificationMethod":"did:example:issuer#key-1","proofPurpose":"assertionMethod","proofValue":"z3aWKamfDFr8xNQoyfmCcyp26PYkzmgEVB5SFfapRazhSomrRgfDhTWP4r1Nu8jNK7nai9GJHBB43RxRsdEAjYzte"}}"#;
/// Written by 0.18.0, through `serde_json::Value` (so its members are sorted).
const VMC: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://registry.trustoverip.org/dtg/context/v1"],"credentialSubject":{"id":"did:example:member"},"id":"urn:uuid:vmc-1","issuer":"did:example:issuer","issuerScope":"public","proof":{"created":"2025-12-11T08:30:15Z","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","proofValue":"z3mpEfmSA2LX2KLSba88RKW2eAPC3spiHwH9BZQCSEqtEubhua4kZGTGs2K2vGmVWYvnDrBe4b5bzj9LL6gt53thV","type":"DataIntegrityProof","verificationMethod":"did:example:issuer#key-1"},"type":["VerifiableCredential","DTGCredential","MembershipCredential"],"validFrom":"2025-12-11T00:00:00Z"}"#;
/// Written by 0.18.0: the member's acknowledgement of [VMC], unsigned.
const ACK: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://registry.trustoverip.org/dtg/context/v1"],"type":["VerifiableCredential","DTGCredential","MembershipCredential"],"issuer":"did:example:member","issuerScope":"directed","validFrom":"2025-12-11T00:00:00Z","credentialSubject":{"id":"did:example:issuer","digestMultibase":"zQmbCoBo3NueoUVEymTNf3tACSQNopYMqMNNgQekhJpWNTk"}}"#;
/// Written by 0.18.0.
const VAC: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://registry.trustoverip.org/dtg/context/v1"],"type":["VerifiableCredential","DTGCredential","AuthorityCredential"],"id":"urn:uuid:vac-1","issuer":"did:example:issuer","issuerScope":"public","validFrom":"2025-12-11T00:00:00Z","validUntil":"2026-12-11T00:00:00Z","credentialSubject":{"id":"did:example:member","authority":{"scope":"did:example:issuer","actions":["read","write"]}},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-12-11T08:30:15Z","verificationMethod":"did:example:issuer#key-1","proofPurpose":"assertionMethod","proofValue":"z2LK2XtcrRkYazDHZ9vNDihtGBSLnJH3aAK1ffW7cCnLh1zfeA1Qthyv57Fi1turGgN3YUFvW3kmgT76gLwJYNdPf"}}"#;
/// Written by 0.18.0.
const VDC: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://registry.trustoverip.org/dtg/context/v1"],"type":["VerifiableCredential","DTGCredential","DelegationCredential"],"id":"urn:uuid:vdc-1","issuer":"did:example:issuer","issuerScope":"directed","validFrom":"2025-12-11T00:00:00Z","validUntil":"2026-12-11T00:00:00Z","credentialSubject":{"id":"did:example:delegate","delegation":{"scope":["sign"]}},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-12-11T08:30:15Z","verificationMethod":"did:example:issuer#key-1","proofPurpose":"assertionMethod","proofValue":"zFhfiEpo7NaYb985QDxi8LTeADcxkETCXyEEeHu2TaT6Qxf5hhBwh36dGUYg8zBMRkCwH29mEN7JAoCvvfKLyT1n"}}"#;

fn at(secs: u64, nanos: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(secs, nanos)
}

/// 2025-12-11T00:00:00.750Z
fn from() -> SystemTime {
    at(1_765_411_200, 750_000_000)
}

/// A year on, plus a quarter second.
#[cfg(not(feature = "context-v3"))]
fn until() -> SystemTime {
    at(1_765_411_200 + 365 * 86_400, 250_000_000)
}

/// 2025-12-11T08:30:15.123456789Z
fn created() -> SystemTime {
    at(1_765_441_815, 123_456_789)
}

fn secret() -> Secret {
    Secret::generate_ed25519(Some("did:example:issuer#key-1"), Some(&[7u8; 32]))
}

fn compact(c: &DTGCredential) -> String {
    serde_json::to_string(c.credential()).unwrap()
}

/// Building and signing from the same instants writes what 0.18.0 wrote.
#[cfg(not(feature = "context-v3"))]
#[tokio::test]
async fn new_credentials_match_the_chrono_wire_form() {
    let secret = secret();

    let mut vrc = DTGCredential::new_vrc(
        "did:example:issuer".into(),
        IssuerScope::Pairwise,
        "did:example:subject".into(),
        from(),
        Some(until()),
    )
    .with_id("urn:uuid:vrc-1");
    vrc.sign(&secret, Some(created())).await.unwrap();
    assert_eq!(compact(&vrc), VRC);

    let mut grant = DTGCredential::new_vmc(
        "did:example:issuer".into(),
        IssuerScope::Public,
        "did:example:member".into(),
        from(),
        None,
        false,
    )
    .with_id("urn:uuid:vmc-1");
    grant.sign(&secret, Some(created())).await.unwrap();
    let grant_json = serde_json::to_value(grant.credential()).unwrap();
    assert_eq!(serde_json::to_string(&grant_json).unwrap(), VMC);

    let ack = DTGCredential::new_member_vmc_for(
        &grant_json,
        "did:example:member",
        IssuerScope::Directed,
        from(),
        None,
    )
    .unwrap();
    assert_eq!(compact(&ack), ACK);

    let mut vac = DTGCredential::new_vac(
        "did:example:issuer".into(),
        IssuerScope::Public,
        "did:example:member".into(),
        "did:example:issuer".into(),
        vec!["read".into(), "write".into()],
        from(),
        until(),
    )
    .unwrap()
    .with_id("urn:uuid:vac-1");
    vac.sign(&secret, Some(created())).await.unwrap();
    assert_eq!(compact(&vac), VAC);

    let mut vdc = DTGCredential::new_vdc(
        "did:example:issuer".into(),
        IssuerScope::Directed,
        "did:example:delegate".into(),
        from(),
        until(),
        vec!["sign".into()],
        None,
    )
    .unwrap()
    .with_id("urn:uuid:vdc-1");
    vdc.sign(&secret, Some(created())).await.unwrap();
    assert_eq!(compact(&vdc), VDC);
}

/// A credential 0.18.0 wrote parses, verifies, and re-serializes byte for byte.
#[test]
fn chrono_written_credentials_round_trip_and_verify() {
    let public = secret().get_public_bytes().to_vec();
    for fixture in [VRC, ACK, VAC, VDC] {
        let parsed: DTGCredential = serde_json::from_str(fixture).unwrap();
        assert_eq!(compact(&parsed), fixture);
        if parsed.credential().proof.is_some() {
            parsed.verify_proof_with_public_key(&public).unwrap();
        }
    }
    let grant: DTGCredential = serde_json::from_str(VMC).unwrap();
    let rewritten = serde_json::to_value(grant.credential()).unwrap();
    assert_eq!(serde_json::to_string(&rewritten).unwrap(), VMC);
    grant.verify_proof_with_public_key(&public).unwrap();
    dtg_credentials::verify_grant_with_public_key(
        &serde_json::from_str::<Value>(VMC).unwrap(),
        &public,
        created(),
    )
    .unwrap();

    let vrc: DTGCredential = serde_json::from_str(VRC).unwrap();
    assert_eq!(vrc.valid_from(), at(1_765_411_200, 0));
    assert_eq!(vrc.valid_until(), Some(at(1_765_411_200 + 365 * 86_400, 0)));
    assert_eq!(vrc.credential().valid_from.as_str(), "2025-12-11T00:00:00Z");
}

/// A timestamp spelled another way keeps its spelling, so a credential signed over it by
/// another implementation verifies and digests as it arrived. 0.18.0 rewrote it as `Z` in
/// whole seconds, which broke both.
#[tokio::test]
async fn a_received_timestamp_keeps_its_text_through_parse_and_verify() {
    let secret = secret();
    let mut vrc = DTGCredential::new_vrc(
        "did:example:issuer".into(),
        IssuerScope::Pairwise,
        "did:example:subject".into(),
        from(),
        None,
    );
    let spelled = "2025-12-11T05:30:00.500+05:30";
    vrc.credential_mut().valid_from = spelled.parse::<Rfc3339Timestamp>().unwrap();
    vrc.sign(&secret, Some(created())).await.unwrap();

    let sent = serde_json::to_string(vrc.credential()).unwrap();
    assert!(sent.contains(&format!("\"validFrom\":\"{spelled}\"")));

    let received: DTGCredential = serde_json::from_str(&sent).unwrap();
    assert_eq!(compact(&received), sent);
    assert_eq!(received.valid_from(), at(1_765_411_200, 500_000_000));
    received
        .verify_proof_with_public_key(secret.get_public_bytes())
        .unwrap();
    assert_eq!(
        received.digest_multibase().unwrap(),
        dtg_credentials::digest_multibase_json(&serde_json::from_str::<Value>(&sent).unwrap())
            .unwrap()
    );
}

/// The model reads RFC 3339 and nothing looser. chrono's serde also took `+0000`, a `UTC`
/// suffix and surrounding whitespace, none of which is RFC 3339.
#[test]
fn a_timestamp_that_is_not_rfc_3339_is_refused() {
    let mut value: Value = serde_json::from_str(ACK).unwrap();
    for bad in [
        "2025-12-11T00:00:00+0000",
        "2025-12-11T00:00:00UTC",
        " 2025-12-11T00:00:00Z",
        "2025-12-11",
        "1765411200",
    ] {
        value["validFrom"] = Value::String(bad.into());
        assert!(
            DTGCredential::try_from(value.clone()).is_err(),
            "{bad:?} was accepted"
        );
    }
}
