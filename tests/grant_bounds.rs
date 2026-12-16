//! Bounds on the lists a VAC or VDC grant carries, and the cost of checking a chain of them.
//!
//! A chain is checked on every presentation, before any signature is, over lists the
//! presenter chooses. Two things keep that cheap: the subset test between a link and its
//! parent is linear rather than quadratic, and the lists are bounded where a credential is
//! parsed or validated ([`MAX_GRANT_ENTRIES`], [`MAX_GRANT_ENTRY_LEN`]), with the whole
//! credential under [`MAX_JSON_SIZE`].

use dtg_credentials::{
    DTGCredential, DTGCredentialError, IssuerScope, MAX_GRANT_ENTRIES, MAX_GRANT_ENTRY_LEN,
    MAX_JSON_SIZE, authority, delegation,
};
use serde_json::Value;
use std::time::{Duration as StdDuration, Instant, SystemTime};

const ROOM: &str = "did:webvh:zroom:example.com:rooms:7f3a";
const BOB: &str = "did:key:zBob";
const AGENT: &str = "did:key:zBobAgent";
const MALLORY: &str = "did:key:zMallory";

/// Far below what the quadratic subset test this replaces took on the inputs below (on the
/// order of 10^10 string comparisons, minutes in a debug build), and far above what the
/// linear one takes (well under a second, even in a debug build on a slow runner). Wide on
/// both sides so the test is not flaky.
const GENEROUS: StdDuration = StdDuration::from_secs(10);

/// How many entries to put in a list that bypasses the bounds through `credential_mut`.
/// Each entry is `"a00000",` — 9 bytes — so the parent stays inside [`MAX_JSON_SIZE`] and
/// is still digested, which is what makes the chain walk reach the subset test.
const HUGE: usize = 100_000;

/// `h` hours after 2026-01-06T10:00:00Z (before it when negative).
fn t(h: i64) -> SystemTime {
    affinidi_time::from_unix_seconds(1_767_693_600 + h * 3600).unwrap()
}

fn entries(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("a{i:05}")).collect()
}

fn vac(actions: Vec<String>) -> Result<DTGCredential, DTGCredentialError> {
    DTGCredential::new_vac(
        ROOM.into(),
        IssuerScope::Public,
        BOB.into(),
        ROOM.into(),
        actions,
        t(0),
        t(24),
    )
}

fn vdc(scope: Vec<String>) -> Result<DTGCredential, DTGCredentialError> {
    DTGCredential::new_vdc(
        BOB.into(),
        IssuerScope::Directed,
        AGENT.into(),
        t(0),
        t(24),
        scope,
        Some(1),
    )
}

fn parse(c: &DTGCredential) -> Result<DTGCredential, DTGCredentialError> {
    DTGCredential::try_from(serde_json::to_value(c).unwrap())
}

fn set_actions(c: &mut DTGCredential, actions: Vec<String>) {
    c.credential_mut().authority_mut().unwrap().actions = actions;
}

fn set_acts(c: &mut DTGCredential, scope: Vec<String>) {
    c.credential_mut().delegation_mut().unwrap().scope = Some(scope);
}

fn too_many(r: &Result<DTGCredential, DTGCredentialError>, member: &str) -> bool {
    matches!(r, Err(DTGCredentialError::TooManyGrantEntries { member: m, found, max })
        if *m == member && *found > *max && *max == MAX_GRANT_ENTRIES)
}

fn too_long(r: &Result<DTGCredential, DTGCredentialError>, member: &str) -> bool {
    matches!(r, Err(DTGCredentialError::GrantEntryTooLong { member: m, found, max })
        if *m == member && *found > *max && *max == MAX_GRANT_ENTRY_LEN)
}

// ---- The bounds, at and past the edge ----

#[test]
fn a_vac_at_the_bounds_is_issued_parsed_validated_and_digested() {
    // The largest grant the bounds permit: every entry at the longest length.
    let actions: Vec<String> = (0..MAX_GRANT_ENTRIES)
        .map(|i| format!("{i:04}{}", "x".repeat(MAX_GRANT_ENTRY_LEN - 4)))
        .collect();
    let c = vac(actions).expect("at the bounds");
    c.validate()
        .expect("inside MAX_JSON_SIZE: the bounds agree with it");
    let back = parse(&c).expect("parses back");
    assert_eq!(
        back.digest_multibase().unwrap(),
        c.digest_multibase().unwrap()
    );
}

#[test]
fn a_vac_listing_too_many_actions_is_refused_wherever_it_is_met() {
    let over = entries(MAX_GRANT_ENTRIES + 1);
    assert!(too_many(&vac(over.clone()), "authority.actions"));

    // Built within the bound, then widened behind the constructor's back.
    let mut c = vac(entries(1)).unwrap();
    set_actions(&mut c, over.clone());
    assert!(too_many(&parse(&c), "authority.actions"), "parse");
    assert!(
        matches!(
            c.validate(),
            Err(DTGCredentialError::TooManyGrantEntries { .. })
        ),
        "validate: {:?}",
        c.validate()
    );

    // Nor may attenuation produce one, even from entries the parent confers.
    let root = vac(entries(2)).unwrap();
    let r = root.attenuate(
        IssuerScope::Directed,
        AGENT.into(),
        vec!["a00000".into(); MAX_GRANT_ENTRIES + 1],
        t(0),
        t(4),
        None,
    );
    assert!(too_many(&r, "authority.actions"), "{r:?}");
}

#[test]
fn an_over_long_action_or_scope_is_refused() {
    let long = "a".repeat(MAX_GRANT_ENTRY_LEN + 1);
    assert!(too_long(&vac(vec![long.clone()]), "authority.actions"));

    let r = DTGCredential::new_vac(
        ROOM.into(),
        IssuerScope::Public,
        BOB.into(),
        long.clone(),
        vec!["read".into()],
        t(0),
        t(24),
    );
    assert!(too_long(&r, "authority.scope"), "{r:?}");

    let mut c = vac(vec!["read".into()]).unwrap();
    c.credential_mut().authority_mut().unwrap().scope = long;
    assert!(too_long(&parse(&c), "authority.scope"));
}

#[test]
fn a_vdc_appointing_for_too_many_or_too_long_acts_is_refused() {
    assert!(vdc(entries(MAX_GRANT_ENTRIES)).is_ok());
    assert!(too_many(
        &vdc(entries(MAX_GRANT_ENTRIES + 1)),
        "delegation.scope"
    ));
    assert!(too_long(
        &vdc(vec!["a".repeat(MAX_GRANT_ENTRY_LEN + 1)]),
        "delegation.scope"
    ));

    let mut c = vdc(entries(1)).unwrap();
    set_acts(&mut c, entries(MAX_GRANT_ENTRIES + 1));
    assert!(too_many(&parse(&c), "delegation.scope"), "parse");

    let root = vdc(entries(2)).unwrap();
    let r = root.redelegate(
        IssuerScope::Directed,
        MALLORY.into(),
        vec!["a00000".into(); MAX_GRANT_ENTRIES + 1],
        t(0),
        t(4),
    );
    assert!(too_many(&r, "delegation.scope"), "{r:?}");
}

// ---- validate() bounds the whole credential, not only its open members ----

/// A modelled list is as long as a counterparty makes it, so the size bound cannot cover
/// the open members alone.
#[test]
fn validate_refuses_a_credential_too_large_in_a_modelled_list() {
    let mut c = vac(entries(1)).unwrap();
    // ~2.4 MB of actions, with no open member at all.
    set_actions(&mut c, entries(270_000));
    assert!(
        matches!(c.validate(), Err(DTGCredentialError::JsonTooLarge { max }) if max == MAX_JSON_SIZE),
        "got {:?}",
        c.validate()
    );
    assert!(matches!(
        c.digest_multibase(),
        Err(DTGCredentialError::JsonTooLarge { .. })
    ));
}

#[test]
fn validate_refuses_a_credential_too_large_in_a_modelled_string() {
    let mut c = vac(vec!["read".into()]).unwrap();
    c.credential_mut().authority_mut().unwrap().scope = "A".repeat(MAX_JSON_SIZE);
    assert!(
        matches!(c.validate(), Err(DTGCredentialError::JsonTooLarge { .. })),
        "got {:?}",
        c.validate()
    );
}

// ---- The chain walk is linear, and refuses over-bound input before it ----

/// The shape the September finding timed: a ~1 MB presentation whose leaf repeats one of its
/// parent's actions. It never reaches a chain walk, because it does not parse.
#[test]
fn a_megabyte_presentation_is_refused_at_parse_quickly() {
    let mut leaf = vac(entries(1)).unwrap();
    set_actions(&mut leaf, vec!["a99999".into(); HUGE]);
    let wire: Value = serde_json::to_value(&leaf).unwrap();
    assert!(serde_json::to_string(&wire).unwrap().len() > 900_000);

    let started = Instant::now();
    let r = DTGCredential::try_from(wire);
    assert!(too_many(&r, "authority.actions"), "{r:?}");
    assert!(started.elapsed() < GENEROUS, "took {:?}", started.elapsed());
}

/// Bypassing the parse bound through `credential_mut` — which only the holder of the model
/// can do — must still not make the chain walk quadratic. Each of the leaf's `HUGE` actions
/// is the parent's last, the worst case for a list scan.
#[test]
fn a_huge_vac_chain_is_walked_in_linear_time_and_a_forged_root_refused() {
    // A root issued by somebody other than the room: forged.
    let mut root = DTGCredential::new_vac(
        MALLORY.into(),
        IssuerScope::Public,
        BOB.into(),
        ROOM.into(),
        entries(1),
        t(0),
        t(24),
    )
    .unwrap();
    set_actions(&mut root, entries(HUGE));
    let last = format!("a{:05}", HUGE - 1);

    let mut leaf = root
        .attenuate(
            IssuerScope::Directed,
            AGENT.into(),
            vec![last.clone()],
            t(0),
            t(4),
            None,
        )
        .expect("within the parent");
    set_actions(&mut leaf, vec![last; HUGE]);

    let started = Instant::now();
    let r = authority::verify_chain(
        &[leaf.clone(), root.clone()],
        ROOM,
        ROOM,
        "a00000",
        AGENT,
        t(1),
    );
    let elapsed = started.elapsed();
    assert!(
        matches!(r, Err(authority::AuthorityError::RootNotGoverning { .. })),
        "{r:?}"
    );
    assert!(elapsed < GENEROUS, "took {elapsed:?}");

    // Still refuses a widening hidden at the end of a long list.
    let mut widened = leaf;
    let mut actions = vec![format!("a{:05}", 0); HUGE - 1];
    actions.push("admin".into());
    set_actions(&mut widened, actions);
    let r = authority::verify_chain(&[widened, root], MALLORY, ROOM, "a00000", AGENT, t(1));
    assert!(
        matches!(&r, Err(authority::AuthorityError::WidensActions { action, .. }) if action == "admin"),
        "{r:?}"
    );
}

#[test]
fn a_huge_vdc_chain_is_walked_in_linear_time_and_a_forged_root_refused() {
    // Alice is the principal; Mallory forges the root.
    let mut root = DTGCredential::new_vdc(
        MALLORY.into(),
        IssuerScope::Directed,
        AGENT.into(),
        t(0),
        t(24),
        entries(1),
        Some(1),
    )
    .unwrap();
    set_acts(&mut root, entries(HUGE));
    let last = format!("a{:05}", HUGE - 1);

    let mut leaf = root
        .redelegate(
            IssuerScope::Directed,
            BOB.into(),
            vec![last.clone()],
            t(0),
            t(4),
        )
        .expect("within the parent");
    set_acts(&mut leaf, vec![last.clone(); HUGE]);

    let started = Instant::now();
    let r = delegation::verify_chain(
        &[leaf.clone(), root.clone()],
        "did:key:zAlice",
        &last,
        BOB,
        t(1),
    );
    let elapsed = started.elapsed();
    assert!(
        matches!(r, Err(delegation::DelegationError::RootNotPrincipal { .. })),
        "{r:?}"
    );
    assert!(elapsed < GENEROUS, "took {elapsed:?}");

    let mut widened = leaf;
    let mut acts = vec![format!("a{:05}", 0); HUGE - 1];
    acts.push("sign:anything".into());
    set_acts(&mut widened, acts);
    let r = delegation::verify_chain(&[widened, root], MALLORY, &last, BOB, t(1));
    assert!(
        matches!(&r, Err(delegation::DelegationError::WidensScope { act, .. }) if act == "sign:anything"),
        "{r:?}"
    );
}
