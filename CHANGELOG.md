# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.19.0] - 2026-12-16

**Breaking:** `chrono` is gone from the API and the dependency graph — see *Changed
(breaking)* below.

### Changed (breaking)

- **Removed `chrono`.** Instants are `std::time::SystemTime`, as in the rest of the
  affinidi-tdk 0.55 generation, and a credential's dates are
  `affinidi_time::Rfc3339Timestamp` (re-exported as `dtg_credentials::Rfc3339Timestamp`),
  which keeps the text it was given. `chrono::DateTime<Utc>` becomes:
  - `SystemTime` in every constructor's `valid_from` / `valid_until`: `new_vmc`,
    `new_member_vmc_for`, `new_vrc`, `new_vic`, `new_vpc`, `new_vac`,
    `new_community_role_vac`, `attenuate`, `attenuate_from_json`, `new_vdc`, `redelegate`,
    `redelegate_from_json`, `new_delegate_vdc_for`, `new_vsc`, `new_endorses_vsc`,
    `new_witnessed_vsc`, `new_vetted_vsc` and `new_presented_vsc`;
  - `SystemTime` in `DTGCredential::sign`'s `create_time`, and in the `at` of
    `verify_grant_with_public_key`, `authority::verify_chain` and
    `delegation::verify_chain`;
  - `SystemTime` from `DTGCredential::valid_from` / `valid_until` and
    `DTGCommon::valid_from` / `valid_until`;
  - `Rfc3339Timestamp` in the public fields `DTGCommon::valid_from` and
    `DTGCommon::valid_until`;
  - `SystemTime` in the error fields of `DTGCredentialError::InvalidValidityWindow`,
    `OutlivesGrant` and `NotValidAt`, `AuthorityError::OutlivesParent` and `NotValidNow`,
    and `DelegationError::OutlivesParent` and `NotValidNow`. Their messages print the
    instant as RFC 3339 (`2025-12-11T00:00:00Z`) rather than chrono's
    `2025-12-11 00:00:00 UTC`.
- The wire form a credential is written in is unchanged: a constructor still writes
  `validFrom` / `validUntil` in whole seconds with `Z`, dropping any fraction, and a proof's
  `created` is written as before. `tests/wire_compat.rs` pins credentials written by 0.18.0
  byte for byte, proofs included.
- A credential read in keeps its timestamps' text. 0.18.0 rewrote
  `2025-12-11T05:30:00.500+05:30` as `2025-12-11T00:00:00Z` on the way back out, so a
  credential another implementation had signed over such a timestamp failed to verify, and
  its digest changed, once parsed; it now verifies and digests as it arrived.
- A credential's timestamps are read as RFC 3339 and nothing looser. chrono's reader also
  took a `+0000` offset, a `UTC` suffix and surrounding whitespace; those are now refused at
  parse, as `verify_grant_with_public_key` and the other wire-form readers already refused
  them.
- An instant passed to a constructor outside the years 0000–9999, which RFC 3339 cannot
  write, is clamped to the nearest one it can. chrono wrote such a year in a form no reader
  accepted.

### Security

- `attenuate_from_json` and `redelegate_from_json` refuse a parent whose `validUntil` is
  present but is not an RFC 3339 timestamp, with `NotAnAuthorityCredential` and
  `MalformedDelegation`. They read it as no expiry before, which let the derived credential
  outlive its parent until a verifier walked the chain.

## [0.18.0] - 2026-12-13

**Breaking:** moves to the affinidi-tdk 0.55 generation — see *Changed (breaking)* below.

### Changed (breaking)

- **Moved to the affinidi-tdk 0.55 generation** (affinidi/affinidi-tdk-rs#1246).
  `affinidi-data-integrity` 0.10 → 0.11, with the `affinidi-tdk` dev-dependency
  0.53 → 0.55. `DataIntegrityProof`, `SignOptions` and `VerifyOptions` appear in this
  crate's API, so a caller has to move to the same generation. `sign` still takes a
  `chrono` creation time and hands it to the signer as the same instant; the proof's
  `created` is written as before (whole seconds, `Z`). `chrono` now names its `serde`
  feature itself, which it had only through affinidi-data-integrity. Needed by VTI's move
  to the same generation.

### Added

- `MAX_JSON_SIZE` (1 MiB) and `DTGCredentialError::JsonTooLarge`: a whole credential held
  as a model (`validate`, `sign`, `verify_proof_with_public_key`, `digest_multibase`), and
  any whole document handed in as JSON, is refused if its compact serialization exceeds the
  bound. Checked after `MAX_JSON_DEPTH`, without allocating the serialization.
- `MAX_GRANT_ENTRIES` (256) and `MAX_GRANT_ENTRY_LEN` (2048 bytes), with
  `DTGCredentialError::TooManyGrantEntries` and `DTGCredentialError::GrantEntryTooLong`: a
  VAC's `authority.actions` and a VDC grant's `delegation.scope` list at most 256 entries,
  and each entry, and a VAC's `authority.scope`, is at most 2048 bytes. Enforced where a
  credential is parsed or validated and by the constructors that build or derive a grant.

### Security

- Bounded the size of untrusted JSON: oversized documents and credentials are rejected
  with `JsonTooLarge` instead of being processed. The bound covers the whole credential,
  not only its open members: a modelled list such as `actions` is as long as a
  counterparty makes it.
- `authority::verify_chain` and `delegation::verify_chain` test each link's actions or acts
  against a set of its parent's rather than scanning the parent's list, so the subset check
  is linear rather than quadratic in what a presenter sends. It runs before any signature
  check: a ~1 MB presentation was measured at 97.6 s before it was refused. `attenuate` and
  `redelegate` use the same set test.

### Changed

- `Cargo.lock` is now tracked so `--locked` builds pin the reviewed dependency tree.

## [0.17.0] - 2026-12-02

**Breaking:** moves to the affinidi-tdk 0.53 generation — see *Changed (breaking)* below.

### Changed (breaking)

- **Moved to the affinidi-tdk 0.53 generation** (affinidi/affinidi-tdk-rs#1204).
  `affinidi-data-integrity` 0.9 → 0.10, `affinidi-secrets-resolver` 0.6 → 0.7 and
  `affinidi-did-common` 0.5 → 0.6, with the `affinidi-tdk` dev-dependency 0.49 → 0.53.
  Types from `affinidi-data-integrity` and `affinidi-secrets-resolver`
  (`DataIntegrityProof`, `SignOptions`, `VerifyOptions`, `Secret`) appear in this crate's
  API, so a caller has to move to the same generation. No source change: nothing here
  used the API that release removed. The tree holds one `affinidi-crypto` (0.5) and one
  DID-crate generation. Needed by VTI's move to the same generation.

## [0.16.0] - 2026-11-24

**Breaking:** `new_vmc` and `new_community_role_vac` take an `IssuerScope`, and a
community-issued VMC may now declare `directed` — upgrade verifiers before issuers emit
it. See *Changed (breaking)* below and README *Upgrading*.

### Added

- **Salting under context v3, behind the `context-v3` feature (off by default)**
  (DTG Core Credentials Working Draft 0.7.0, *Base Structure* and *Digest Encoding —
  Salting*; trustoverip/dtgwg-cred-spec#87). With the feature on, every constructor lists
  `DTG_CONTEXT_V3` (`https://registry.trustoverip.org/dtg/context/v3`) second and draws a
  `salt` of `SALT_LEN` (32) fresh random bytes, base-58-btc multibase, when the credential
  is built — so re-proofing keeps it and re-issuing draws a new one. A parse accepts `v3`
  only with a salt decoding to exactly 32 bytes. `with_purposes` keeps `v3`, which defines
  `purposes` as `v2` does. The feature is off because the registry has not yet published
  `contexts/v3.jsonld`, and until its digest is recorded issuers MUST NOT emit `salt`:
  enable it on verifiers first, and on issuers only once `v3` is published. The salt is
  drawn with `rand` (already in the dependency graph), an optional dependency of the
  feature.
- `DTGCommon::salt`, `SALT_LEN`, and `DTGCredentialError::InvalidSalt`.

### Changed (breaking)

- **A community's grant is `directed` at minimum** (DTG Core Credentials, *Correlation
  Scope* and *VMC*; trustoverip/dtgwg-cred-spec#86). A community-issued VMC may declare
  `directed` or `public` — `public` where the community is open to outsiders — and only
  `pairwise` is refused (`IssuerScopeTooNarrow { minimum: Directed }`, before:
  `minimum: Public`). `new_member_vmc_for` acknowledges a `directed` grant.
- **`new_vmc(issuer, issuer_scope, subject, …)`** and
  **`new_community_role_vac(community, issuer_scope, member, …)`** take the community's
  declaration as a new second parameter; `new_community_role_vac` refuses `pairwise`
  with `IssuerScopeTooNarrow`. Pass `IssuerScope::Public` to keep 0.15 behaviour.
- **A `salt` under context v1 or v2 is refused** (`InvalidSalt`) in every build, feature
  on or off: neither context defines it. Before, it passed through `DTGCommon::extra`.
- `DTGCommon` gains the `salt` field.

### Documentation

- README states Working Draft 0.7.0: contexts v1 and v2 supported, v3 pending.
- "member VTC" wording in `new_vmc`/`new_vic` now reads VTC or VTN, after
  trustoverip/dtgwg-cred-spec#83.

## [0.15.0] - 2026-11-24

**Breaking:** moves to the affinidi-tdk 0.49 generation — see *Changed (breaking)* below.

### Changed (breaking)

- **Moved to the affinidi-tdk 0.49 generation.** `affinidi-data-integrity` 0.8 → 0.9,
  `affinidi-secrets-resolver` 0.5 → 0.6 and `affinidi-did-common` 0.4 → 0.5, with the
  `affinidi-tdk` dev-dependency 0.36 → 0.49. Types from `affinidi-data-integrity` and
  `affinidi-secrets-resolver` (`DataIntegrityProof`, `SignOptions`, `VerifyOptions`,
  `Secret`) appear in this crate's API, so a caller has to move to the same generation.
  The tree now holds one `affinidi-crypto` (0.4) and one DID-crate generation; before,
  `trust-tasks-proof` pulled a second set in through the dev-dependency, which is why the
  automated `affinidi-tdk` 0.37 bump (#46) failed to build.

## [0.14.0] - 2026-11-10

**Breaking:** a VAC states purposes of use (DTG Core Credentials, context `v2`), and
`verify_chain` holds a chain to them — see *Changed (breaking)* below.

### Added

- **A VAC states purposes of use** (DTG Core Credentials, *Purposes of Use*;
  trustoverip/dtgwg-cred-spec#84). `credentialSubject.purposes` is optional, `{"scope":"any"}`
  or `{"scope":"listed","purposes":[...]}` with a non-empty list of registered names or
  absolute IRIs, each once; absent means `any`, and `any` never grants `modelTraining`.
  `dtg_credentials::purposes::PurposeScope` models it, read strictly (an `any` carrying
  `purposes`, an empty list or a duplicate is refused at parse). A VAC stating it lists
  `DTG_CONTEXT_V2` (`https://registry.trustoverip.org/dtg/context/v2`) second, which is now
  recognized beside `v1`; a VAC stating it under `v1` is refused.
- **`verify_chain` enforces the chain rule and reports the effective purposes.** A link
  stating none takes its parent's; a link stating purposes its parent does not grant is
  `AuthorityError::WidensPurposes`. The root states the grant, so only a root naming
  `modelTraining` can pass it on. `VerifiedAuthority::purposes` carries the result.
- `DTGCredential::with_purposes` states them (switching the context to `v2`), and
  `with_purposes_under` refuses at issue purposes wider than those the parent states.

### Changed (breaking)

- `CredentialSubjectAuthority` gains `purposes`, `VerifiedAuthority` gains `purposes`, and
  `AuthorityError` gains `WidensPurposes`; `DTGCredentialError` gains `InvalidPurposes`
  (non-exhaustive).

- **did:scid parties are matched by their DID.** Chain verification (`verify_chain`,
  delegation chains) and the acknowledgement/acceptance pairing compare an issuer,
  subject, presenter, governing party or principal by DID, ignoring a did:scid `?src=`
  locator (VTI-KEY-160): `did:scid:vh:1:<scid>?src=a.example` and `did:scid:vh:1:<scid>`
  are one party. A did:scid and its did:webvh log are still two. Every other DID compares
  as before. A proof's `verificationMethod` is still bound to its issuer exactly.
- Depends on `affinidi-did-common` directly (already in the graph through
  `affinidi-data-integrity`).

### Security

- **`DTGCredential::verify_proof_with_public_key` now refuses a proof that was not made by
  a key of the credential's issuer.** It verified the signature under the key it was handed
  but never checked that the proof's `verificationMethod` belongs to `issuer`, so a caller
  that resolved the method the proof names and then trusted `issuer()` accepted a credential
  naming any issuer, signed by anyone. It now returns
  `DTGCredentialError::ProofNotFromIssuer`, as `verify_grant_with_public_key` already did;
  the two share one check. A method belongs to the issuer when the DID before its `#` is
  exactly the issuer, when it is the issuer itself, or when it is a bare `#fragment` (read
  against the issuer — `verify_grant_with_public_key` previously refused that form). The
  comparison is verbatim. A caller signing with a key whose id is not a method of the issuer
  will now see its own credentials refused; give the signing secret the issuer's method id.

## [0.13.0] - 2026-10-01

### Changed

- **`affinidi-data-integrity` 0.7 → 0.8.** `DataIntegrityProof`, `SignOptions`,
  `VerifyOptions` and `DataIntegrityError` are part of this crate's API, so this is a
  breaking release. 0.8 is the release that moved `affinidi-bbs` to 0.4 (0.7.14 did the
  same in a patch release, affinidi-tdk-rs #912). A caller still on data-integrity 0.7
  would see two proof types; move both together. No wire change: credentials and proofs
  are byte-identical to 0.12.
- Dev-dependency `affinidi-tdk` 0.16 → 0.22.

## [0.12.0] - 2026-09-30

**Conformance to the current DTG Core Credentials draft (Working Draft 0.6.0) and its frozen
v1 context.** Every credential this release emits differs on the wire from what 0.11 emitted,
and every credential 0.11 emitted is refused here. See *Upgrading from 0.11* below before
bumping.

> [!IMPORTANT]
> **Wire break with no upgrade ordering.** A 0.12 verifier refuses 0.11 credentials (old
> context, no `issuerScope`, retired types) and a 0.11 verifier refuses 0.12 credentials
> (unknown context and type). The specification makes credentials issued before its
> Implementers Draft non-conformant, so there is no legacy alias to stage through: upgrade
> a deployment's issuers and verifiers together and re-issue what they hold. Every digest
> changes, so acknowledgements, attenuations and acceptances are re-derived too.

### Changed — the v1 context

- `@context` is `["https://www.w3.org/ns/credentials/v2",
  "https://registry.trustoverip.org/dtg/context/v1", …]`, exported as `W3C_VC_V2_CONTEXT`
  and `DTG_CONTEXT_V1`. `https://firstperson.network/credentials/dtg/v1` is gone and is not
  accepted as an alias.
- A parse now requires the W3C context **first** (v2, or v1.1 under the legacy profile) and
  `DTG_CONTEXT_V1` **second**, compared as exact strings; further contexts may follow.
  Otherwise `DTGCredentialError::InvalidContext` (or `UnknownVCVersion` for a missing W3C
  context).
- `type` must hold `VerifiableCredential`, `DTGCredential` and **exactly one** concrete
  subtype; `PersonhoodCredential` is accepted only on a `MembershipCredential`, as the
  non-authoritative hint the spec permits. Any other string — a second subtype, a
  duplicate, an undefined or retired type — is `DTGCredentialError::InvalidType`.
  `@context` and `type` are checked before the subject, so a retired type is reported by
  name rather than as an unmatched subject shape.
- The Working Draft 01 wire name `digest` for a VMC's `digestMultibase` is no longer
  accepted.

### Added — `issuerScope`

- `IssuerScope { Pairwise, Directed, Public }`: serialized exactly lowercase, parsed
  case-sensitively (`FromStr`), ordered narrowest first, with `satisfies(minimum)`.
- `DTGCommon::issuer_scope` is a REQUIRED top-level member. A credential without it, or with
  any other value, does not parse. Accessors on `DTGCommon` and `DTGCredential`.
- Every constructor takes it, except where the specification fixes it: `new_vmc` always
  declares `public` (a community-issued grant can declare nothing else, and one that does is
  refused at parse and by `validate()` with `IssuerScopeTooNarrow`), and
  `new_community_role_vac` likewise. `new_member_vmc_for` refuses a grant not declaring
  `public` with `NotAMembershipGrant`.

### Added — `StatementCredential` (VSC)

- `DTGCredentialType::Statement`, `CredentialSubject::Statement(CredentialSubjectStatement {
  id, predicate, object, witness_context, extra })`, and `StatementObject { Id,
  DigestMultibase, Value }` — exactly one member, refused otherwise. Unmodelled subject
  members are kept in `extra`, because a verifier MUST ignore members a profile does not
  define and a digest must survive the round trip.
- `check_predicate_iri`: a predicate is an absolute IRI in NFC, compared byte for byte.
  CURIEs (`dtg:witnessed`), bare terms, relative references, whitespace and non-NFC
  spellings are `InvalidPredicate`. New dependency: `unicode-normalization`.
- Predicate constants `ENDORSES_V1`, `WITNESSED_V1`, `VETTED_V1`, `PRESENTED_V1`, and
  `PredicateProfile::core(iri)` with each profile's object kinds, `taskContext` requirement
  and minimum `issuerScope`. A statement under a core predicate is held to its profile at
  parse, in `validate()` and so in `sign()`: `MissingTaskContext`, `MissingTaskDigest`,
  `IssuerScopeTooNarrow`, `ProfileViolation`.
- Constructors: `new_vsc` (any predicate), `new_endorses_vsc`, `new_witnessed_vsc`,
  `new_vetted_vsc`, `new_presented_vsc`. The witnessed and presented constructors take the
  referenced credential in its wire form and read the subject from it — its `issuer`, or its
  `credentialSubject.id` — so the profile's subject–object rule holds by construction.
  `new_witnessed_vsc` carries over `new_vwc_for_session`'s checks on the `witness/session`
  document.
- Verifier checks for the subject–object rules: `witnesses_issuance_of(&credential)` and
  `witnesses_presentation_of(&credential)`.
- `DTGCredential::statement()` / `predicate()`, `DTGCommon::statement()` / `statement_mut()`.

### Added — predicate acceptance

- `PredicateAcceptList`, failing closed: `from_iris([...])`, or
  `from_registry_json(accept_list_json, &[PredicateStatus::…])` over the registry's
  `accept-list.json` (types `RegistryAcceptList`, `AcceptListEntry`, `AdditionalMember`,
  `PredicateStatus`). `accept(&vsc)` validates the statement, matches its predicate exactly
  — no equivalence is followed — and applies the entry's constraints (object kind,
  `taskContext`, minimum `issuerScope`, required members). An unknown member of a
  predicate entry is refused rather than ignored, since it may be a constraint this
  version cannot apply; unknown build metadata on the envelope is ignored. The envelope
  carries `commit`, which is what a verifier pins (the registry does not tag releases).

### Added — VAC `maxAttenuation` and role VACs

- `AuthorityGrant::max_attenuation` (`authority.maxAttenuation`). `with_max_attenuation(n)`
  sets it on a root; `attenuate` / `attenuate_from_json` take the child's, refuse a child of
  a `0` parent or one above `n - 1`, and default to `n - 1` under a bounded parent.
  `authority::verify_chain` enforces both the per-link rule
  (`AuthorityError::RaisesMaxAttenuation`) and the per-ancestor depth
  (`AuthorityError::ExceedsMaxAttenuation`). Before this, a spec-conformant VAC carrying
  `maxAttenuation` did not parse at all.
- `new_community_role_vac(community, member, role, from, until)`: a `public` VAC with
  `scope` the community DID and `actions` `["role:<role>"]`, the replacement for role
  endorsements. `create::role_action` and `create::ROLE_ACTION_PREFIX` spell the action.

### Removed

- `EndorsementCredential`, `WitnessCredential` and `RCardCredential`:
  `DTGCredentialType::{Endorsement, Witness, RCard}`, `CredentialSubject::{Endorsement,
  Witness, RCard}`, `CredentialSubjectEndorsement`, `CredentialSubjectWitness`,
  `CredentialSubjectRCard`, and `new_vec`, `new_vwc`, `new_vwc_for_session`, `new_rcard`.
  Credentials of those types are refused at parse. `WitnessContext` stays, as the
  `witnessed/1` subject member.
- `new_member_vmc` and `new_delegate_vdc`, deprecated since 0.10.0.
- `impl Default for DTGCommon`: a default would have to invent an `issuerScope`. Build
  credentials with the `new_*` constructors.

### Changed — also breaking

- New parameters: `issuer_scope` after the issuer on `new_vrc`, `new_vic`, `new_vpc`,
  `new_vac`, `new_vdc`; after the party on `new_member_vmc_for` and `new_delegate_vdc_for`;
  first on `attenuate`, `redelegate`, and after the parent on `attenuate_from_json`,
  `redelegate_from_json`. `attenuate` and `attenuate_from_json` also take a trailing
  `max_attenuation: Option<u32>`.
- `AuthorityGrant` gains a field, so an exhaustive struct literal needs `max_attenuation`.
  `AuthorityError` gains two variants.
- `DTGCredentialError` gains `MissingTaskDigest`, `InvalidContext`, `InvalidType`,
  `IssuerScopeTooNarrow`, `InvalidPredicate`, `ProfileViolation`, `PredicateNotAccepted`
  and `MalformedAcceptList`; `MissingTaskContext` now means a statement profile's
  requirement.
- A malformed document fails deserialization as `MalformedCredential` wrapping the serde
  error, where it previously surfaced serde's error directly.
- `validate()` (and so `sign()` and `verify_proof_with_public_key()`) re-runs the parse
  checks over the model, so a credential mutated out of shape through `credential_mut()` is
  refused before it is signed.
- `WitnessContext` omits unset members instead of serializing them as `null`.

### Upgrading from 0.11

| 0.11 | 0.12 |
| --- | --- |
| `new_vrc(i, s, from, until)` | `new_vrc(i, IssuerScope::Pairwise, s, from, until)` (and `new_vic`, `new_vpc` likewise) |
| `new_vmc(c, m, from, until, phc)` | unchanged — declares `public` |
| `new_member_vmc_for(&g, m, from, until)` | `new_member_vmc_for(&g, m, scope, from, until)` |
| `new_vac(i, s, scope, actions, from, until)` | `new_vac(i, IssuerScope::Public, s, scope, actions, from, until)` |
| `vac.attenuate(s, actions, from, until)` | `vac.attenuate(scope, s, actions, from, until, None)` |
| `new_vdc(i, s, from, until, scope, depth)` | `new_vdc(i, IssuerScope::Directed, s, from, until, scope, depth)` |
| `new_delegate_vdc_for(&g, d, from, until)` | `new_delegate_vdc_for(&g, d, scope, from, until)` |
| `vdc.redelegate(s, scope, from, until)` | `vdc.redelegate(issuer_scope, s, scope, from, until)` |
| `new_vec(i, s, from, until, v)` | `new_endorses_vsc(i, scope, s, v, from, until)?` |
| a role `EndorsementCredential` | `new_community_role_vac(community, member, "vetter", from, until)?` |
| a vetting `EndorsementCredential` | `new_vetted_vsc(i, IssuerScope::Directed, s, payload, &session, from, until)?` |
| `new_vwc_for_session(i, s, from, until, &session, digest, ctx)` | `new_witnessed_vsc(i, scope, &edge_credential_json, &session, from, until, ctx)?` — the subject and digest are read from the edge credential |
| `DTGCredentialType::Endorsement` / `Witness` | `DTGCredentialType::Statement`, then `predicate()` against `ENDORSES_V1` / `WITNESSED_V1` |
| matching `"WitnessCredential"` in `type` | match `credentialSubject.predicate == WITNESSED_V1`, and accept it through a `PredicateAcceptList` |
| `"https://firstperson.network/credentials/dtg/v1"` | `dtg_credentials::DTG_CONTEXT_V1` |

Anything that builds DTG credential JSON by hand needs `issuerScope` and the new context too,
or this release refuses it.

## [0.11.0] - 2026-09-22

**The first published release since 0.9.1.** 0.10.0 was never published to crates.io, so
this release carries both 0.10.0's changes (issue-time validation, the `_for` grant
constructors) and the `taskDigestMultibase` work below. A consumer on 0.9.x crosses both
at once; see *Upgrading from 0.9* at the end of this section before bumping.

**A credential can bind to the trust task document it cites, not only name it.** Adds
`taskDigestMultibase`, which the only VWC-issuing flow the specifications define requires
and which this library could not produce.

> [!IMPORTANT]
> **API break:** `DTGCommon` has a new public field, `task_digest_multibase`. Construction
> through `..Default::default()`, as every `new_*` constructor does, is unaffected; an
> exhaustive struct literal needs the extra field. `new_vwc` is **deprecated**, not
> removed: it compiles and behaves as before, but a build with `-D warnings` fails until it
> moves to `new_vwc_for_session`. Nothing changes on the wire for a credential without the
> new member, and an older release carries one through a round trip in `DTGCommon::extra`,
> so there is no upgrade ordering.

### Added — `taskDigestMultibase`

`witness/session/submit` (dtgwg-trust-tasks-tf), Conformance item 1: the VWC the witness
delivers MUST carry `taskContext` equal to the `id` of the `witness/session` document that
opened the session **and** `taskDigestMultibase` equal to that document's *task digest*
(Trust Tasks §4.9.3). It leaves the member's schema to DTG Core Credentials, which proposes
it in trustoverip/dtgwg-cred-spec#56: a top-level member, REQUIRED wherever `taskContext`
is REQUIRED. An `id` locates the exchange; only the digest binds the credential to it,
because anyone can write a different document reusing the `id`.

- `DTGCommon::task_digest_multibase`, with accessors on `DTGCommon` and `DTGCredential`.
  Modelled, so a non-string value is refused at parse. A VWC without one still
  deserializes, since every VWC issued before now lacks it.
- `task_digest_multibase_json(document)`: the task digest — the document with its
  **top-level** `proof` removed (a `proof` inside `payload` stays), JCS, sha2-256 multihash,
  base58btc. That is `digest_multibase_json` over a Trust Task document instead of a
  credential; the separate name is there because Trust Tasks also defines a *step digest*
  that includes the `proof`, and the two must not stand in for each other.
- `DTGCredential::new_vwc_for_session(issuer, subject, valid_from, valid_until, &session,
  digest, witness_context)` reads both `taskContext` and `taskDigestMultibase` from the
  `witness/session` document, so the pair cannot disagree. It takes the edge digest as
  REQUIRED, and refuses a document that is not the opening `witness/session` — a
  `witness/session/submit` document, a `#response`, or one whose `threadId` is not its own
  `id` — with the new `DTGCredentialError::NotAWitnessSession`.
- `DTGCredential::with_task_citation(&document)` / `set_task_citation` set both members
  from one document on any credential type, e.g. a `vetting/session` statement.
- `DTGCredential::cites_task(&document)` checks that `taskContext` is the document's `id`
  and that `taskDigestMultibase` matches its recomputed task digest, comparing decoded
  multihash bytes. A credential with no `taskDigestMultibase` is `Ok(false)`, never an
  `id`-only match; an algorithm this library does not implement is an error, never a
  recompute under sha2-256.
- `DTGCredentialError::MalformedTaskDocument` for a document with no string `id`.

The test vector is not ours: `tests/task_citation.rs` reproduces the `taskDigestMultibase`
printed in `vetting/session/0.1` for its session document, and verifies the Vetting
Statement printed there against it.

### Deprecated

- `DTGCredential::new_vwc`. It cannot set `taskDigestMultibase`. Use
  `new_vwc_for_session`.

### Changed

- `taskContext` is documented as the `id` of the document that initiated the innermost
  exchange (Trust Tasks §4.9.1), not a `threadId`. For `witness/session` the two are equal;
  in general a `threadId` need not be unique.

### Upgrading from 0.9

Three compile-time changes, none of which changes a credential on the wire:

1. **`DTGCredentialError` is `#[non_exhaustive]`** (from 0.10.0). An exhaustive `match`
   on it needs a wildcard arm. It also gains nine variants across the two releases:
   `InvalidValidityWindow`, `JsonTooDeep`, `MalformedCredential`, `NotTheGrantSubject`,
   `NotValidAt`, `OutlivesGrant` and `ProofNotFromIssuer` in 0.10.0, and
   `NotAWitnessSession` and `MalformedTaskDocument` here.
2. **Three constructors are deprecated, not removed.** They compile and behave as before,
   but a build with `-D warnings` fails until each is replaced:
   - `new_member_vmc` → `new_member_vmc_for(grant, member, …)` (0.10.0)
   - `new_delegate_vdc` → `new_delegate_vdc_for(grant, delegate, …)` (0.10.0)
   - `new_vwc` → `new_vwc_for_session(…, &session, digest, witness_context)` (0.11.0)

   The `_for` forms take the party you expect the grant to name and refuse a mismatch;
   pass the identity whose key will sign the answer, established independently of the
   grant.
3. **`DTGCommon` has a new public field, `task_digest_multibase`** (0.11.0). Construction
   through `..Default::default()` is unaffected; an exhaustive struct literal needs the
   extra field.

Behaviourally, 0.10.0 also refuses more at issue and verify time: a validity window that
does not open before it closes, and JSON nested past `MAX_JSON_DEPTH`. A conforming issuer
emits neither. Those checks make a verifier stricter, so upgrade **verifiers first**, as
for 0.10.0; the 0.11.0 change adds no ordering of its own. The 0.10.0 section below has the
detail.

## [0.10.0] - 2026-09-11

> [!NOTE]
> **Never published to crates.io.** 0.10.0 was merged and versioned but no `v0.10.0` tag
> was pushed, so crates.io went from 0.9.1 to 0.11.0. Everything below first ships in
> 0.11.0, and a consumer upgrading from 0.9.x takes both sections at once.

**Issue-time validation, and a way to answer a grant only on your own behalf.** No function
signatures change, and nothing changes on the wire for a well-formed credential. Several
calls now refuse input they used to accept; each is listed below.

> [!IMPORTANT]
> **API break:** `DTGCredentialError` is now `#[non_exhaustive]` and gains seven variants.
> A consumer matching on it exhaustively needs a wildcard arm. Future error variants are
> not breaking changes.
>
> `new_member_vmc` and `new_delegate_vdc` are **deprecated**, not removed. They compile and
> behave as before, but a build with `-D warnings` fails until it moves to the `_for` forms.
> Together these are why this is 0.10.0 rather than 0.9.2: a `cargo update` on
> `dtg-credentials = "0.9"` does not pick it up, so no consumer's build changes without a
> deliberate bump.

### Added — answering a grant takes the party you expect it to name

`DTGCredential::new_member_vmc_for(grant, member, valid_from, valid_until)` and
`DTGCredential::new_delegate_vdc_for(grant, delegate, valid_from, valid_until)` build the
member's acknowledgement and the delegate's acceptance exactly as the constructors they
replace do, reading both parties off the grant — and then compare the grant's
`credentialSubject.id` with the party the caller passed, refusing a mismatch with the new
`DTGCredentialError::NotTheGrantSubject { expected, found }`.

The old constructors took the party from the grant and had nothing to compare it against.
The digest binds the answer to the grant, so what they produced was binding evidence, but
nothing in their signatures obliged a caller to confirm that the grant named whoever was
answering it. That is the shape `verify_chain` was in before 0.8.0 and 0.9.1 put the
presenter in its signature, and the remedy is the same: the obligation is now a parameter.
Pass the identity whose key will sign the answer, established independently of the grant.

### Added — an answer may not outlive its grant

Both `_for` constructors read the grant's `validUntil` and refuse, with
`DTGCredentialError::OutlivesGrant`, an answer whose `validUntil` is later than the grant's —
or absent, against a grant that expires. An acknowledgement dated past its grant records
consent to a membership that has already ended. A grant `validUntil` that is not an RFC 3339
timestamp is refused as a malformed grant rather than read as no expiry.

### Added — `verify_grant_with_public_key`

Behind `affinidi-signing`. Verifies a grant **in its wire form**, before it is answered:

1. it carries a `proof` (`NotSigned` otherwise);
2. the proof verifies under the given key, over the document without its `proof`;
3. the proof's `verificationMethod` belongs to the grant's `issuer` — the DID before the `#`
   fragment is exactly the issuer (`ProofNotFromIssuer`);
4. the validity window is well formed and contains the given instant (`NotValidAt`).

A grant with no `issuer` or `validFrom`, or with a timestamp or proof that cannot be read, is
`MalformedCredential`. Resolve the key from the issuer's DID document: a key taken from the
grant, or from whoever sent it, establishes nothing about the issuer.

`acknowledges`, `accepts` and the new constructors gain a **Security** section. A binding is
evidence; an edge is complete only when both proofs and both windows have verified.

### Changed — a validity window must open before it closes

Every constructor that returns a `Result` — `new_vac`, `new_vdc`, `attenuate`,
`attenuate_from_json`, `redelegate`, `redelegate_from_json`, and the acknowledgement and
acceptance constructors — now refuses a `validUntil` at or before `validFrom`, with the new
`DTGCredentialError::InvalidValidityWindow`. Before, each returned a credential that is never
valid. A chain built from one was caught by `verify_chain`; a standalone credential was
caught nowhere, and `sign` put a proof on it.

The constructors that return `Self` cannot refuse, so the new `DTGCredential::validate`
checks their output, and `sign` calls it before signing. Call it yourself if you sign with
another backend. Both ends are compared at whole seconds, which is all the wire form carries.
A `validFrom` in the past is still accepted: backdating is how a re-issued credential keeps
the date the original took effect.

### Changed — open JSON is bounded in depth

A VEC's `endorsement`, `credentialStatus`, and the unmodelled top-level members in
`DTGCommon::extra` are open `serde_json::Value`s, and digesting, signing and verifying walk
them recursively. A value nested a few thousand levels deep overflowed the stack and aborted
the process instead of returning an error.

The new `MAX_JSON_DEPTH` (64, counted from the top of the credential) bounds them, reported
as the new `DTGCredentialError::JsonTooDeep`. The check does not recurse, and runs ahead of
everything that does: in `digest_multibase_json` and `digest_json`, in `attenuate_from_json`
and `redelegate_from_json`, in `digest_multibase` and `digest`, and in `validate` — which
`sign` calls, and which `verify_proof_with_public_key` now calls too, so a credential this
library would refuse to sign does not verify either.

64 is well inside serde_json's default parser limit of 128, so anything signed here parses
back in a stock verifier, and a credential received over the wire is bounded by that parser
before it arrives. The bound cannot help a caller that builds a deeper `Value` itself,
because dropping one recurses too.

`new_vec` and `with_credential_status` gain a **Security** section: both embed their input
verbatim, and a consumer must verify the proof and the issuer's standing before relying on
any of it.

## [0.9.1] - 2026-09-09

Closes the two findings in #22 and #23.

> [!IMPORTANT]
> **This release is API-breaking despite the patch version.** `delegation::verify_chain`
> takes a new `presenter` argument. The version was chosen deliberately — 0.9.0 published
> hours earlier and has no known consumers — but note that Cargo treats `0.9.1` as
> semver-compatible with `0.9.0`, so anyone depending on `dtg-credentials = "0.9"` picks
> this up on a routine `cargo update` and gets a compile error naming the new parameter.

### Changed — a VDC is not a bearer credential either (breaking)

`delegation::verify_chain` now takes `presenter: &str` and requires the leaf to appoint
it, refusing otherwise with the new `DelegationError::NotTheDelegate`. Nothing else about
the chain changed.

0.8.0 did this for the VAC and left the VDC alone, and the asymmetry was the whole of the
gap: `VerifiedDelegation.delegate` was returned, so a caller *could* compare it, but
nothing in the signature obliged them to — exactly the shape the VAC was in before 0.8.0,
where two consumers each discovered the omission independently and patched around it.

This is Working Draft 02's **Invocation Binding** rule, stated normatively: a verifier
MUST NOT accept a party as acting in the delegator's name unless that party demonstrates
control of the verification method associated with `credentialSubject.id`. A VDC presented
without that demonstration is evidence a delegation exists, not evidence that whoever
presented it is the delegate.

Delegation is if anything the sharper case. A captured VAC replays whatever it confers; a
captured VDC replays *as somebody*, and every act it carries is attributed to the
principal. Only the leaf's delegate is asked for anything — the parties above it are not
present, which is what keeps re-delegation working.

### Added — upgrade ordering, for every breaking release so far

A new **Upgrading** section in the README states which end moves first, and why: verifiers
before issuers, for 0.7.0, 0.8.0 and this release alike.

A new credential reaching an old verifier is the direction that misleads. 0.7 changed
`parent` from an `id` to a `digestMultibase`, so a 0.6 verifier compares a digest against
an `id` and reports a broken chain — printing both values, with nothing to say they are
different *kinds* of identifier. It reads as a tampered or interleaved chain, which is
what that error means every other time. An old verifier cannot be taught to say otherwise,
so the fix is ordering rather than a better message.

The other direction was already safe and loud: an old credential reaching a new verifier
fails with `InvalidDigest`, which names the Working Draft 01 `sha256:<hex>` form
explicitly.

### Fixed — `BrokenLink` documented its fields as identifiers

`AuthorityError::BrokenLink` described `named` and `presented` as "the `id` the link points
at" and "the `id` of the credential actually presented". Both have carried digests since
0.7.0. The wording is plausibly part of why the skew above reads as a mismatched chain to
whoever goes looking, so it now says `digestMultibase`, and the variant's own documentation
points at the upgrade ordering. `DelegationError::BrokenLink` documented its fields not at
all, and now matches.


## [0.9.0] - 2026-09-09

**Two additions from the conformance audit in #10**, which the Working Draft 02 work
closed without. Both are additive: no API breaks, and nothing changes on the wire for a
credential that does not use them.

### Added — `credentialStatus` can be set on a credential being built

[`DTGCredential::with_credential_status`] and its non-consuming `set_credential_status`
attach the status mechanism through which a verifier determines whether a credential has
been revoked. `DTGCommon::credential_status` has been modelled since 0.7.0, but only so
that an entry already on the wire survived a round trip without changing the digest — a
credential built by one of the `new_*` constructors had no way to acquire one short of
reaching through `credential_mut`.

This is CONDITIONAL on a VDC rather than required, which is why it is a setter and not a
constructor parameter. A verifier must be able to establish that an appointment is in force
without contacting the delegator, and either of two things satisfies that: a `validUntil`
short enough that expiry alone bounds the exposure, or a status entry it can check. A VDC
MUST carry one where its validity exceeds the freshness window the governing VTC or VTN
defines for delegations, and MAY omit it otherwise. That window is governance this library
does not know, so it cannot decide which side of the condition a given VDC falls on;
demanding the entry from every caller would forbid the short-validity case the
specification prefers.

Neither `delegation::verify_chain` nor `authority::verify_chain` resolves the entry.
Revocation remains a live lookup the caller performs.

### Added — `PartialEq` on `DTGCredentialType`

Consumers had to assert by pattern (`matches!`) rather than by equality; `assert_eq!` now
works and reports the actual variant when it fails. `Eq` is derived alongside it.

## [0.8.0] - 2026-09-09

**A VAC is not a bearer credential.** This release implements the rule and removes the
field that was standing in for it.

### Changed — `verify_chain` requires the presenter to be the leaf's subject (breaking)

`authority::verify_chain` already took a `presenter`, and used it for one thing: comparing
it against the leaf's optional `audience`. A leaf without an `audience` was therefore
accepted from **anybody**, which made a captured presentation a bearer token — the chain
names what may be done, not who is doing it.

It now requires the leaf to grant to `presenter`, and refuses otherwise with the new
`AuthorityError::NotThePresenter`. This is the rule
[PR #41](https://github.com/trustoverip/dtgwg-cred-spec/pull/41) states normatively: a
verifier MUST NOT accept a party as holding the authority a VAC confers unless that party
demonstrates control of the verification method associated with the presented VAC's
`credentialSubject.id`. Only the leaf's subject demonstrates anything — the links above it
are not present and are asked for nothing, which is what keeps attenuation working.

Both known consumers were already doing this by hand, having each hit the gap
independently: `vti-rooms-dtg`'s chain verifier and its nomination check both call
`verify_chain` and then re-compare the subject themselves, with a comment explaining why
they must. Two copies of a check is one place for it to be forgotten, so it moves here.

`presenter` must be an identifier whose key control the caller has already established for
that request. Passing a value read out of the request body reduces the check to a string
comparison an attacker chooses both sides of.

### Removed — `authority.audience` (breaking, on the wire and in the API)

Gone from `AuthorityGrant`, from `attenuate` and `attenuate_from_json` (which each lose
their trailing `Option<String>` parameter), and from the verifier along with
`AuthorityError::WrongAudience`.

Once the presenter must be the subject, an `audience` can only name that same subject —
adding nothing — or name somebody else, which no presentation can ever satisfy. PR #41
removes it for exactly that reason, and it is removed here rather than kept as a weaker
second check.

The property was also being read two incompatible ways, which is what brought this
forward: this library compared it to the **presenter**, while
`trusttasks.org/spec/rooms/keys/present/0.1` described it as the party the presentation is
**for** — "a host's identifier, normally". An implementation that followed the registry
minted leaves the verifier refused every time. See
[dtgwg-trust-tasks-tf#414](https://github.com/trustoverip/dtgwg-trust-tasks-tf/issues/414).
The destination question is real and is answered one layer up, by the trust task
document's `recipient` member, which its `proof` covers.

**Migrating.** Drop the final argument from `attenuate`/`attenuate_from_json` calls. Where
you passed the agent's DID, it was already redundant with `subject`. Where you passed a
verifier's or host's identifier, that binding now belongs on the request document, not the
credential. Callers already comparing the leaf's subject to the presenter can delete that
check.


## [0.7.0] - 2026-09-08

Brings the library up to **Working Draft 02** of the DTG Core Credentials
specification. Both drafts the 0.6.0 release tracked have merged — the VAC as PR #29 and
the VDC as PR #19 — and the digest encoding changed underneath them. This release is
breaking on the wire as well as in the API.

### Changed — the digest encoding (breaking, on the wire)

Working Draft 02 replaced the `sha256:<lowercase hex>` digest with a **base58btc
multibase multihash**, and renamed the property that carries it from `digest` to
`digestMultibase`. Every cross-credential reference in the specification now uses that one
encoding: the member-issued VMC's digest of the grant it acknowledges, the VWC's of the
edge credential it attests, a VAC's `authority.parent`, and a VDC's `delegation.parent`
and `delegation.accepts`.

- `DTGCredential::digest_multibase` is the conformant digest, and now excludes the
  top-level `proof` — it previously included it, which is why it was deprecated. It is
  un-deprecated. `digest_multibase_json` is its wire-form counterpart.
- `DTGCredential::digest` and `digest_json` are **deprecated**. They still emit the
  Working Draft 01 form, unchanged, so a caller migrating can recompute an old digest to
  compare against one they stored.
- `CredentialSubjectMembership::digest` and `CredentialSubjectWitness::digest` are renamed
  to `digest_multibase`, serializing as `digestMultibase`. The old property name `digest`
  is still **accepted when parsing**, so credentials issued against Working Draft 01 still
  deserialize. Their *values* do not compare — an old digest reaching a new verifier fails
  with `InvalidDigest` rather than as a silent mismatch, which is the intended outcome.
- **Digests are compared as decoded bytes, never as strings.** The specification requires
  it, because one digest has more than one spelling, and a string comparison would report
  a mismatch where the two credentials agree. `verify_digest`, `acknowledges` and chain
  verification all decode. `digests_match` and `decode_digest_multibase` are public for
  callers doing the comparison themselves.
- A digest naming a hash algorithm this library does not implement is **rejected**
  (`UnsupportedDigestAlgorithm`) rather than treated as a mismatch. A governing party may
  require a stronger hash, and a verifier that conflated the two would silently downgrade
  that choice into a failed comparison.

### Changed — `authority.parent` is a digest, not an `id` (breaking)

An attenuated VAC now names its parent by digest. This is the change with the most
reasoning behind it in the specification, and it is worth restating: a digest names
nothing that can be fetched. Verification cannot come to depend on network availability,
a verifier cannot be induced to make a request against an address of the *holder's*
choosing, and nobody hosting an identifier learns when a credential is used.

It also binds a link to the exact claims its issuer narrowed from. Re-issuing a parent
with different claims orphans the VACs attenuated from it — each must be re-derived, which
for a chain of narrowing authority is the intended behaviour — while re-proofing it with
identical claims leaves them undisturbed, because the digest excludes `proof`.

- `DTGCredential::attenuate` no longer requires the parent to carry an `id`, and
  `DTGCredentialError::AttenuationParentHasNoId` is deprecated and never returned. Not
  needing a top-level identifier merely in order to be referenced is precisely what the
  change was for.
- `DTGCredential::attenuate_from_json` is new: attenuate a VAC that **arrived from a
  counterparty**, digesting the bytes received rather than a re-serialisation of the
  parse. The same distinction `new_member_vmc` has always drawn.
- `authority::AuthorityError::Digest` is new, for a digest that cannot be *read*. Distinct
  from `BrokenLink` on purpose: a malformed chain and a widening one are different
  findings, and a verifier that reported one as the other would mislead whoever reads the
  log.

### Added — the VDC, which was previously a type name and nothing else

0.6.0 shipped `new_vdc` as a `DelegationCredential` type string over a bare subject. It
carried no `delegation` object, formed no edge, and had no chain verification. All of that
is now implemented.

- `DelegationGrant` and `CredentialSubject::Delegation`: `scope`, `parent`, `maxDepth`,
  `accepts`.
- `DTGCredential::new_vdc` now takes the appointment: a non-empty `scope`, a required
  `valid_until`, and an optional `max_depth`. **Signature change.**
- `DTGCredential::new_delegate_vdc` — the delegate's **acceptance**, built from the
  grant's wire form. The acceptance is REQUIRED: a grant alone establishes what the
  delegator appointed, not what the delegate agreed to, and a delegator cannot produce the
  countersignature. Same consent rule as a membership edge, for the same reason.
- `DTGCredential::accepts` — the delegation counterpart of `acknowledges`: checks the
  digest *and* that the two halves are the right types and name the same parties in
  mirrored roles.
- `DTGCredential::redelegate` and `redelegate_from_json`. Re-delegation is **opt-in**,
  the opposite default from a VAC's attenuation. A delegate speaks in the principal's
  name, so the principal keeps the register of who may do so; absence of `maxDepth`
  prohibits it, and setting it above zero is the delegator's only way to authorise one.
- `delegation::verify_chain` — scope subset, expiry not beyond the parent's, each link
  issued by its parent's delegate, depth budget narrowing on the way down, and a chain
  terminating in a root delegation issued by the principal.

  It returns what the chain **appoints** for, and deliberately not whether the act is
  permitted. A VDC moves the permission question; it does not answer it. Whether the
  *principal* may perform the act is the caller's check, against whatever the act requires
  of them — and the reach of a delegated act is the intersection of the two, never the
  union.

### Changed — `validUntil` is REQUIRED on a VAC and a VDC (breaking)

`new_vac`, `attenuate`, `new_vdc` and the delegation constructors take a
`DateTime<Utc>` rather than an `Option`, and both chain verifiers reject a link without
one (`NoExpiry`). For a VAC the reasoning is sharper than for a VDC: nothing about the
subject's current standing is consulted when one is verified, so authority that does not
expire is authority nobody can withdraw by waiting.

### Added — `credentialStatus`, and unmodelled members survive a round trip

`DTGCommon::credential_status` is modelled, and `DTGCommon::extra` captures top-level
members this library does not name at all. Both exist for the same reason: a
parse-then-re-serialise used to drop them silently, changing a credential's digest.

This narrows, but does not close, the "digest what you received" hazard — a timestamp is
still normalized on the way out, so `2026-01-06T10:00:00.000+00:00` and the
`2026-01-06T10:00:00Z` this library re-emits are the same instant and different bytes.
The wire-form constructors remain the safe habit, and there is a test pinning exactly
that.

Status is modelled but **not resolved**: no revocation checking is performed anywhere in
this crate.

### Fixed

- `new_member_vmc` probed `credentialSubject` for `digest` when deciding whether it had
  been handed a grant or an acknowledgement. After the rename it would have accepted an
  acknowledgement as a grant, and acknowledging one forms no edge. It now probes both
  spellings.

### Notes — what is deliberately not implemented

Three changes to the VAC are in flight upstream and are not here. `audience` is kept
until the last of them lands, rather than removing a shipped field twice.
*(Superseded by 0.8.0, which implements PR #41 and removes `audience`.)*

- Revocation via `credentialStatus`, cascading to everything attenuated below
  ([PR #39](https://github.com/trustoverip/dtgwg-cred-spec/pull/39)).
- A `maxAttenuation` ceiling, bounding depth per-ancestor rather than only globally
  ([PR #40](https://github.com/trustoverip/dtgwg-cred-spec/pull/40)).
- Key control at invocation, which **removes `audience`** as redundant
  ([PR #41](https://github.com/trustoverip/dtgwg-cred-spec/pull/41)). Neither chain
  verifier establishes that the party presenting a chain controls the leaf's subject
  identifier; a VAC and a VDC are both non-bearer, and that demonstration belongs to the
  trust task in which they are exercised.

Correlation scope (PR #30) retired the R-DID / M-DID / C-DID / P-DID identifier types in
favour of a holder-declared `pairwise` | `directed` | `public`. Nothing to implement yet —
the specification has not named the property that carries the declaration — so this
release only drops the retired names from the documentation.

### Changed — dependencies

- Dependencies updated to their current releases. Three are semver-major: `sha2` 0.10 → 0.11,
  and — dev-only — `chacha20poly1305` 0.10 → 0.11 and `rand` 0.8 → 0.10. The `sha2` bump is
  the one worth noting: `affinidi-data-integrity` already pulls `sha2` 0.11 through
  `affinidi-crypto`, so the library was linking two copies of it and hashing with the older
  one. The library graph now carries a single `sha2`. Digest output is unchanged — the tests
  that pin known digests pass untouched.
- `affinidi-tdk` 0.10 → 0.12 (dev-dependency; the examples' DIDs and signing).
- The `data_room` example moves to the `rand` 0.10 API (`rand::rng()`, `rand::Rng`) and off
  the now-deprecated `Key::from_slice`/`Nonce::from_slice` in `chacha20poly1305`.

## [0.6.0] - 2026-09-03

Adds the two credentials that confer rather than assert: the **VAC** (verifiable authority
credential) and the **VDC** (verifiable delegation credential). Both track drafts —
`trustoverip/dtgwg-cred-spec` PR #29 and #19 respectively — and their shapes may move before
those are approved. They are marked as such in the API docs.

### Added

- `DTGCredentialType::{Authority, Delegation}`, `CredentialSubject::Authority`, and the
  `AuthorityGrant` object it carries: `scope`, `actions`, and the optional `parent` and
  `audience` that make attenuation work.
- `DTGCredential::{new_vac, new_vdc}`, following the existing `new_v*` constructors.
- `DTGCredential::attenuate` — derive a narrower VAC from one you hold, without the issuer.
  This is what lets a member equip an agent with four hours of read-only access instead of
  lending it their own standing authority.
- `authority::verify_chain` — **the part that matters.** Issuing a VAC is a struct and a
  signature; what stops a holder acquiring authority they were never given is a verifier
  refusing a chain that widens. Anyone can mint a well-formed VAC naming any scope and any
  actions, and it will verify perfectly as a *credential*. What makes it worthless is that
  its chain does not reach the party governing the scope.

  Seven rules, each closing one way of getting more than was granted: the chain must reach a
  root issued by the governing party; no link may add an action, widen scope, or outlive its
  parent; each link's issuer must be its parent's subject (so a grant cannot be grafted onto
  someone else's chain); `audience`, where set, must be the presenter; and depth is bounded
  at 8, because verification is linear and runs on every presentation.

- `DTGCommon::{authority, authority_mut}` accessors. The mutable one exists so tests can
  build chains `attenuate` would refuse — nothing stops another implementation emitting such
  JSON, so the verifier must be tested against it directly.

### Notes

- **Resolution is bearer-side.** `verify_chain` takes the whole chain as a slice and never
  dereferences `parent` to fetch a link it was not given. Deliberate: resolving over the
  network would make verification depend on availability, turn every `id` into a request the
  verifier can be induced to make against an address the *holder* chooses, and signal
  credential use to whoever hosts the identifier. `id` values are identifiers, not locators.
- **An empty `actions` list confers nothing, not everything.** Refused by the constructor and
  at the deserialization boundary, so it cannot be reached either way.
- `DTGCredentialType` is `#[non_exhaustive]`, so the two new variants are not a breaking
  change for callers matching with a wildcard arm. Callers matching exhaustively need one arm
  each.

### Fixed

- Both examples now declare `required-features = ["affinidi-signing"]`. A
  `--no-default-features` build previously failed on them while the library
  itself compiled fine, and the error named `.sign()` rather than the disabled
  backend

## [0.5.0] - 2026-08-30

`new_member_vmc` in 0.4.0 took a parsed `DTGCredential` and digested it. That is wrong for
the case it exists to serve. `DTGCommon` does not model `credentialStatus`, which every VMC
issued against a status list carries, so parsing a *received* grant and re-serialising it
drops that member — and the acknowledgement went out carrying a digest over a document the
community never issued. Both credentials verify; only the digest comparison fails, with
nothing in either to say why.

### Added

- `digest_json()`, the digest computed over a credential in its **wire form**. This is the
  one to use for anything received. `DTGCredential::digest()` now delegates to it and is
  documented as safe only for a credential built in-process

### Changed

- **BREAKING:** `DTGCredential::new_member_vmc()` takes the grant as `&serde_json::Value`
  — the JSON the community sent — rather than a parsed `DTGCredential`, and reads the
  member, the community and the digest from it. Its errors are now all
  `NotAMembershipGrant`, naming which part of the document was missing or wrong


## [0.4.0] - 2026-08-30

Membership is a **pair** of VMCs, and this release is what makes the second one
expressible. DTG Core Credentials defines a community-issued VMC (the membership grant) and
a member-issued VMC (the acknowledgement) whose `credentialSubject.digest` binds it to the
grant; a member-issued VMC whose digest matches no valid grant MUST NOT be treated as
completing a membership edge. This library could not represent that: `CredentialSubjectBasic`
is `deny_unknown_fields` over `id` alone, so an acknowledgement carrying a digest could not
be built or deserialized as a VMC at all.

### Added

- `DTGCredential::new_member_vmc()` builds the member-issued half from the grant it
  acknowledges, computing the digest and reading both parties off the grant — so the two
  halves cannot disagree about who they are between. Refuses anything that is not a
  community-issued grant
- `DTGCredential::acknowledges()` answers whether a member-issued VMC completes a given
  grant's edge: right types, mirrored parties, matching digest. It deliberately checks
  neither proof nor validity window — proof verification needs a resolver this crate does
  not hold, and whether a window is current is a question about an instant the caller
  chooses
- `DTGCredential::digest()`, the specification's digest: `sha256:` + lowercase hex SHA-256
  over the JCS (RFC 8785) canonical form **excluding the top-level `proof`**. One
  computation now serves both places the spec uses a digest — the member-issued VMC and the
  VWC. Excluding `proof` is what lets an acknowledgement survive its grant being re-signed
- `DTGCredential::subject_digest()` reads the `digest` off whichever subject carries one
- `CredentialSubjectMembership`, the VMC subject, carrying the OPTIONAL `digest`

### Changed

- **BREAKING:** a `MembershipCredential` now deserializes with
  `CredentialSubject::Membership`, not `CredentialSubject::Basic`. A `{ id, digest }`
  subject is shape-identical to a VWC subject and the untagged enum matches `Witness`
  first, so the subject object alone cannot say which it is — only the credential's `type`
  can. `TryFrom<DTGCommon>` therefore normalizes whichever variant the untagged match
  landed on, the same way it already re-wrapped a `Basic` subject as `Witness` on a VWC.
  Deserialization is deterministic rather than order-dependent, and code matching on a
  VMC's subject sees one shape rather than two
- **BREAKING:** `CredentialSubject` has a new variant. A match over it must be updated;
  the variant is last and is never selected by the untagged match, so nothing that
  deserializes changes shape beyond the VMC normalization above
- **BREAKING:** a `MembershipCredential` whose subject fits none of those shapes — an
  endorsement subject, or a `witnessContext`, which belongs to a VWC and has no meaning
  here — is now refused as `UnknownCredential` rather than accepted unexamined. The
  `Membership` arm previously took any subject at all
- `new_vmc()` documents itself as the community-issued grant and builds a `Membership`
  subject. The wire form is unchanged: `digest` is absent on a grant, and skipped when
  `None`

### Deprecated

- `DTGCredential::digest_multibase()`. It emits a base58btc multibase multihash over the
  credential *including* its proof — neither the encoding nor the coverage the
  specification requires, so digests it produced never interoperated. This was the known
  divergence documented at the top of the README, which that README no longer carries.
  `verify_digest()` now compares against `digest()`, so a conformant credential from
  another implementation verifies and one built on `digest_multibase()` does not


## [0.3.0] - 2026-08-29

### Added

- `id` property on `DTGCommon`, the OPTIONAL top-level credential identifier of the W3C VC
  Data Model. It was missing entirely, so a credential built with this library could not
  carry one — and a counterparty that keys credentials by `id` had nothing to key on. Every
  reciprocal `MembershipCredential` an OpenVTC member issued was rejected by the VTC for
  exactly this reason, with the rejection arriving as a problem-report the member's client
  discarded, so the failure was silent on both sides
- `DTGCredential::with_id()` and `DTGCredential::set_id()` to set it while building, and
  `DTGCredential::id()` / `DTGCommon::id()` to read it back. `id` is inside what a Data
  Integrity proof covers, so it MUST be set before `sign()`; a test pins that (adding or
  changing it afterwards invalidates the proof)

### Changed

- **BREAKING:** `DTGCommon` has a new public field. Construction through
  `..Default::default()` (as every `new_*` constructor does) is unaffected; an exhaustive
  struct literal will need the extra field

## [0.2.0] - 2026-08-10

### Added

- `taskContext` property on `DTGCommon`, per the Trust Task Context Binding section of the
  new specification. It is REQUIRED on a `WitnessCredential` and OPTIONAL elsewhere.
  Previously this property was silently dropped on deserialization, which broke signing and
  verification of any spec-conformant VWC: `sign()` serializes the credential, so a dropped
  `taskContext` meant issuers signed a document missing the field and verifiers hashed a
  different document than the one that was signed
- `DTGCredential::task_context()` and `DTGCommon::task_context()` accessors
- `DTGCredential::digest_multibase()`, computing the digest of a credential for use as the
  `digest` of a Witness Credential attesting it
- `DTGCredential::verify_digest()`, checking a VWC's `digest` against the credential it
  claims to witness
- `DTGCredentialError::MissingTaskContext` and `DTGCredentialError::Canonicalization`

### Changed

- Tracked the [DTG Core Credentials specification](https://github.com/trustoverip/dtgwg-cred-spec)
  v1.0 Working Draft 01, which supersedes the v0.3 proposal draft this library was built against
- **BREAKING:** `DTGCredential::new_vwc()` takes a required `task_context: String` argument
- **BREAKING:** Deserializing a `WitnessCredential` without a `taskContext` now fails with
  `DTGCredentialError::MissingTaskContext`
- Added `multibase`, `sha2` and `serde_json_canonicalizer` as direct dependencies (all were
  already present transitively via `affinidi-data-integrity`)

### Deprecated

- `DTGCredentialType::RCard`, `CredentialSubject::RCard`, `CredentialSubjectRCard` and
  `DTGCredential::new_rcard()`. Working Draft 01 reclassifies the r-card as a verifiable data
  structure (VDS) rather than a `DTGCredential` subtype, to be defined by the planned
  *DTG Verifiable Data Structures* specification. These will be removed in a future release

### Notes

- **⚠️ KNOWN SPEC DIVERGENCE — VWC `digest` encoding.** WD-01 requires the VWC `digest` to be
  encoded as `sha256:` followed by a lowercase hex digest. This library instead emits a
  multibase-encoded multihash (base58btc, `z...`), matching the W3C `digestMultibase`
  convention used elsewhere in the VC ecosystem. The underlying hash — SHA-256 over the JCS
  (RFC 8785) canonical form — is identical; only the encoding differs.
  **VWCs produced by this library do not interoperate with spec-conformant implementations
  in either direction:** `verify_digest()` rejects conformant VWCs, and conformant verifiers
  reject ours. Unresolved; to be raised with the DTGWG. See README.md

## [0.1.3] - 2026-06-06

### Changed

- Updated `affinidi-data-integrity` dependency from 0.6 to 0.7
- Updated `affinidi-tdk` dev-dependency from 0.6 to 0.7

## [0.1.2] - 2026-04-30

### Changed

- Updated `affinidi-data-integrity` dependency from 0.5 to 0.6

### Fixed

- Migrated to the `affinidi-data-integrity` 0.6 API

## [0.1.1] - 2026-03-29

### Changed

- `DTGCredential::sign()` is now an `async` method (breaking change) to align with upstream `affinidi-data-integrity` v0.5
- Updated `affinidi-data-integrity` dependency from 0.4 to 0.5
- Updated `affinidi-tdk` dev-dependency from 0.5 to 0.6
- Relaxed `tokio` dev-dependency version from 1.49 to 1
- Updated repository URL to `https://github.com/OpenVTC/dtg-credentials`
- Enabled crate publishing (`publish = true`)

## [0.1.0] - 2026-02-25

Never published to crates.io; `publish` was enabled in 0.1.1.

### Added

- Initial release
- Support for W3C VC 1.1 and 2.0 specifications
- DTG credential types: VMC, VRC, VIC, VPC, VEC, VWC, and RCard
- Credential signing via W3C Data Integrity Proof (JCS EdDSA 2022)
- Credential verification with public key bytes
- Optional `affinidi-signing` feature for integrated signing support
