# Hearsay MVP Implementation Specification

**Version:** 1.1  
**Status:** Approved implementation handoff  
**Date:** August 22, 2026  
**Audience:** An implementation agent with no prior project context

---

## 1. Purpose of this document

This document defines exactly what must be created for the first Hearsay MVP. It is intended to be sufficient for an implementation agent to design, build, test, and demonstrate the system without access to earlier conversations.

The MVP is a local command-line prototype built in Rust on top of THCLab KERIOX. It proves that:

1. people can create stable, transferable KERI identifiers with pre-rotation;
2. an individual can attest that another individual is personally known to them;
3. an organization can have controllers;
4. a founder can invite a second controller, and the second controller must explicitly accept;
5. an organization can attest that an individual is personally known to it only after every Hearsay controller has approved the exact action;
6. the subject of the attestation does not need to approve or participate in its issuance;
7. a fresh verifier can validate the relevant key histories, witness receipts, controller approvals, application records, and later rotations.

This is not a production system. It is a technical MVP designed to validate the core identity, governance, attestation, and verification flows.

---

## 2. Approved product decisions

These decisions are fixed for this implementation unless a blocking technical fact makes one impossible.

| Area | Approved decision |
|---|---|
| Product name | Hearsay |
| CLI binary | `hearsay` |
| Implementation language | Rust |
| KERI implementation | THCLab KERIOX |
| KERIOX pin | Commit `ddcd2aba2de6199ec776ea5b1affdf5819dca410` |
| Transport | Existing KERIOX HTTP transport |
| Iroh | Out of scope |
| User interface | Local CLI only |
| Mobile and web | Out of scope |
| Passkeys | Out of scope |
| External claims | Website, email, and social proofs are out of scope |
| Domain relationships | Only `controller` and `knows` |
| Membership or guest roles | Out of scope |
| Trust scores | Out of scope |
| Transitive trust | Out of scope |
| Personal attestation types | Exactly one: `knows` |
| Organization attestation types | The same `knows` type |
| Subject consent | Not required for `knows` |
| Organization creation | Starts with Theo as the only controller |
| Adding Zarinah | Theo invites; Zarinah must explicitly accept |
| Hearsay organization approval policy after addition | Both Theo and Zarinah must approve organization attestations and revocations |
| KERI group signing threshold | May remain `1` for the MVP |
| Witnesses | Three existing KERIOX witnesses, with a required receipt tally of two |
| Coordination | Local files plus existing witness mailbox behavior; no new coordination server |
| Revocation | Included as an attestation lifecycle operation, not a relationship type |

### 2.1 Critical threshold distinction

KERIOX's KERI group signing threshold may remain `1` after Zarinah is added. This is accepted for the MVP.

Hearsay must nevertheless enforce a separate application-level controller policy:

```text
Embassy controllers: Theo, Zarinah
Hearsay approval threshold: 2 of 2
KERIOX group event threshold: 1
```

Consequences:

- both Theo and Zarinah must sign Hearsay approval records covering the exact organization action;
- Hearsay must refuse to finalize or verify an organization attestation unless both approvals are present and valid;
- one controller may perform the final KERI group event signature because the KERI threshold is `1`;
- a generic KERI verifier will validate the group event but will not enforce Hearsay's two-approval rule;
- therefore, the MVP must not claim that the Embassy is cryptographically controlled by a KERI 2-of-2 threshold;
- the Hearsay verifier, not the generic KERI threshold alone, is authoritative for the MVP's organization-governance semantics.

This limitation must be documented in the README and surfaced in verbose verification output.

---

## 3. Canonical example and terminology

The CLI demonstration uses four named actors. Names are local aliases; AIDs are authoritative.

| Alias | Type | Meaning |
|---|---|---|
| Theo | Individual | Founder and controller of the Embassy |
| Zarinah | Individual | Invited second controller of the Embassy |
| George | Individual | Subject of `knows` attestations |
| Embassy | Organization | A separate group AID controlled through Hearsay by Theo and Zarinah |

The intended graph is:

```text
Theo     --controller-------> Embassy
Zarinah  --controller-------> Embassy

Theo     --knows-----------> George
Embassy  --knows-----------> George
```

No other relationship is part of the MVP.

### 3.1 Individual AID

A stable, transferable KERI identifier controlled by an individual's rotating keys.

### 3.2 Organization AID

A stable KERI group identifier representing an organization. It is separate from every individual controller AID.

### 3.3 Controller

An individual AID recognized by Hearsay as authorized to approve organization actions.

A controller is not a member, guest, employee, owner, or beneficiary. Those concepts do not exist in the MVP.

### 3.4 `knows`

`knows` is the only attestation relationship in the MVP. It is a unilateral, signed assertion from one issuer AID about one subject AID. Formally:

> `knows` means the issuer asserts an established real-world acquaintance with the subject.

It does not imply recommendation, reputation, membership, authorization, legal-identity verification, or any transitive relationship.

For an individual issuer, the human-readable meaning is:

> Theo says that he personally knows George.

For an organization issuer, the human-readable meaning is:

> George is personally known to the Embassy.

The organization statement means that the organization made the assertion under its Hearsay controller policy. It does not prove that every controller has personally met George, that George has a legal identity, or that George is trustworthy in every context.

### 3.5 Witness

An existing KERIOX process that validates and stores KERI events and produces signed receipts. Hearsay does not implement new witness software in this MVP.

### 3.6 Watcher

An existing KERIOX infrastructure role used when necessary for OOBI and KEL resolution. It is infrastructure, not a Hearsay domain concept.

### 3.7 Alias

A local, human-readable name such as `theo`, `zarinah`, `george`, or `embassy`. Aliases are never authoritative and must never be signed in place of an AID.

---

## 4. Scope

### 4.1 Required features

The implementation must provide all of the following:

1. Start or connect to three KERIOX witnesses and, where required by KERIOX, a watcher.
2. Create transferable individual AIDs for Theo, Zarinah, and George.
3. Generate current and next keys at inception.
4. Persist current and next key material locally.
5. Publish inception events and collect at least two of three witness receipts.
6. Export and import contact/OOBI bundles.
7. Perform a file-based live challenge-response proving current control of George's AID.
8. Let Theo issue `KnowsV1` about George.
9. Anchor application-record SAIDs in KERI interaction events.
10. Create the Embassy as a stable group AID initially controlled by Theo.
11. Let Theo create a controller invitation for Zarinah.
12. Require Zarinah to sign an explicit controller acceptance.
13. Rotate the Embassy group AID to include a second controller key while retaining the same Embassy AID.
14. Publish and verify a `ControllerSetV1` record mapping the organization to Theo and Zarinah and requiring two Hearsay approvals.
15. Let Theo propose an Embassy `knows` attestation about George.
16. Require both Theo and Zarinah to sign controller approvals over the exact proposal.
17. Permit one controller to finalize the KERI group interaction event after both Hearsay approvals exist.
18. Verify the complete result from a fresh local state directory.
19. Rotate Theo's individual AID using the previously committed next key and prove that earlier attestations remain valid.
20. Revoke individual and organization attestations using the same applicable authorization rules.
21. Provide a deterministic end-to-end demonstration script and automated integration tests.

### 4.2 Explicit non-goals

Do not implement any of the following:

- iOS or Android applications;
- a browser application or HTTP product API;
- passkeys;
- iroh;
- custom KERI-over-iroh transport;
- a new witness or watcher implementation;
- email, website, or social-account claims;
- membership, guest, employee, or owner roles;
- recommendation attestations;
- arbitrary attestation schemas;
- notes, confidence scores, ratings, or reputation scores;
- trust propagation or friend-of-friend calculations;
- subject acceptance of `knows`;
- public profiles or a public people directory;
- delegated AIDs;
- ACDC credentials or TEL registries;
- weighted thresholds;
- controller removal or replacement;
- adding a third controller;
- different policies for different organization actions;
- automatic revocation discovery through a hosted index;
- production-grade encrypted key custody;
- a claim of general KERI interoperability.

---

## 5. System invariants

The following rules are non-negotiable.

1. **Stable identifiers:** attestations refer to stable AIDs, never directly to transient public keys.
2. **Separate identities:** the Embassy has its own AID, distinct from Theo and Zarinah.
3. **No implied organization assertion:** Theo personally knowing George does not automatically make George personally known to the Embassy.
4. **No implied controller rights:** being personally known does not grant controller rights.
5. **Explicit controller consent:** Zarinah does not become a controller merely because Theo names her; her signed acceptance is required.
6. **Exact-payload approvals:** a controller approval signs the exact proposal digest. Any mutation invalidates the approval.
7. **All approvals required:** after Zarinah is added, every Embassy attestation and revocation requires valid approvals from both Theo and Zarinah.
8. **KERI/application distinction:** a KERI-valid organization event is not a Hearsay-valid organization action unless the required Hearsay approvals are also valid.
9. **Unilateral attestation:** George does not sign, approve, revoke, or control assertions made by Theo or the Embassy.
10. **Issuer-only revocation:** only the original issuer, under its current authorization rules, can revoke its attestation.
11. **Immutable records:** issued records are never edited. Changes are represented by later records.
12. **Local verification:** the CLI verifies signatures, KEL state, anchors, approvals, and receipts; it does not trust a server's `valid=true` response.
13. **No private-key logging:** private seeds and signatures' secret inputs must never appear in logs, errors, bundles, or test snapshots.
14. **Fresh-verifier test:** the complete demo must succeed from an empty verifier state directory.
15. **Honest status language:** without supplied revocation evidence or a complete record index, output must not claim that an attestation is definitely unrevoked.

---

## 6. High-level architecture

```text
+-------------------+       HTTP/OOBI       +-------------------+
| hearsay CLI       | --------------------> | KERIOX Witness 1  |
| Theo state        |                       +-------------------+
+-------------------+                       +-------------------+
                                            | KERIOX Witness 2  |
+-------------------+       HTTP/OOBI       +-------------------+
| hearsay CLI       | --------------------> +-------------------+
| Zarinah state     |                       | KERIOX Witness 3  |
+-------------------+                       +-------------------+
                                                    |
+-------------------+       HTTP/OOBI               | mailbox / receipts
| hearsay CLI       | ------------------------------+
| George state      |
+-------------------+                       +-------------------+
                                            | KERIOX Watcher    |
+-------------------+                       +-------------------+
| hearsay CLI       |
| Fresh verifier    |       Local files
+-------------------+ <----------------> invitations, approvals,
                                      proposals, proof bundles
```

### 6.1 Components to build

#### A. `hearsay` CLI

The user-facing executable. It parses commands, loads local state, invokes the domain and KERIOX adapters, writes workflow bundles, and prints human-readable or JSON output.

#### B. Hearsay domain library

Owns the strict application schemas and verification rules:

- `KnowsV1`;
- `RevocationV1`;
- `ControllerInvitationV1`;
- `ControllerAcceptanceV1`;
- `ControllerSetV1`;
- `OrganizationActionProposalV1`;
- `ControllerApprovalV1`;
- proof-bundle manifests;
- controller-policy evaluation;
- current attestation status from supplied evidence.

Only `controller` and `knows` are domain relationships. Invitation, acceptance, proposal, approval, proof, and revocation records are workflow or lifecycle records.

#### C. KERIOX adapter

A narrow wrapper around the pinned KERIOX commit. It must provide the small set of operations needed by Hearsay without exposing unrelated KERI functionality through the CLI.

#### D. Local store

Stores:

- KERIOX Redb data;
- current and next key seeds;
- AIDs and aliases;
- organization metadata;
- application records addressed by SAID;
- imported contacts/OOBIs;
- proposals and approvals;
- proof bundles.

Use `keri_sdk::store::KeriStore` as the baseline for KERI state persistence.

#### E. Existing KERIOX infrastructure

Use the upstream THCLab demo infrastructure or an equivalent Compose setup. Hearsay must not implement its own witness, watcher, or mailbox service for the MVP.

### 6.2 Components not to build

- no central Hearsay server;
- no database shared among Theo, Zarinah, and George;
- no hosted record index;
- no REST API;
- no relay;
- no iroh gateway;
- no GUI.

---

## 7. Upstream dependency baseline

Use the following baseline:

```text
Repository: https://github.com/THCLab/keriox
Commit:     ddcd2aba2de6199ec776ea5b1affdf5819dca410
Branch at verification time: master
License:    EUPL-1.2
```

At that commit, the relevant package versions include:

```text
keri-sdk:        0.1.9
keri-controller: 0.17.13
keri-core:       0.17.13
```

Use a Git dependency pinned to the exact commit, or vendor the source with an explicit provenance file. Do not follow an unpinned branch in CI.

### 7.1 Relevant KERIOX capabilities

The pinned code provides:

- transferable identifier inception;
- current and next key persistence;
- rotation helpers;
- KEL access;
- interaction-event anchoring;
- arbitrary CESR-signed envelopes;
- witness notification and mailbox queries;
- group inception and multisig request handling;
- Redb persistence;
- OOBI and watcher-related operations.

### 7.2 Known KERIOX constraints accepted by this MVP

1. Group rotation from one controller to two is not exposed as one complete high-level Hearsay operation. Implement it in the adapter using KERIOX low-level state and event-generation APIs.
2. The group signing threshold may remain `1`.
3. Hearsay's two-controller rule is enforced through signed application approvals.
4. `KeriStore` persists current and next seeds as plaintext CESR seed strings. This is acceptable only for this local prototype.
5. KERIOX networking is HTTP-oriented. Do not add iroh.
6. KERIOX witness mailbox sequencing can require repeated queries. Encapsulate this behavior and make it idempotent.

### 7.3 License requirement

Add `THIRD_PARTY_NOTICES.md` and record that KERIOX is EUPL-1.2. Do not make product-distribution claims without a license review.

---

## 8. Repository layout

Create one Rust package named `hearsay`. Do not split the MVP into multiple Cargo crates. Internal modules may be introduced or reorganized as the implementation grows; the exact module boundaries below are suggestions, not a required architecture.

```text
hearsay/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── LICENSE
├── THIRD_PARTY_NOTICES.md
├── src/
│   ├── main.rs
│   ├── domain.rs
│   ├── keriox.rs
│   ├── store.rs
│   └── commands.rs
├── config/
│   └── local-network.example.json
├── infrastructure/
│   ├── README.md
│   └── docker-compose.yml
├── tests/
│   ├── identity_inception.rs
│   ├── identity_rotation.rs
│   ├── challenge_response.rs
│   ├── individual_attestation.rs
│   ├── controller_addition.rs
│   ├── organization_attestation.rs
│   ├── revocation.rs
│   └── fresh_verifier.rs
├── test-vectors/
│   ├── records/
│   └── expected-saids.json
└── demo/
    ├── complete-demo.sh
    └── reset-demo.sh
```

### 8.1 Internal responsibility boundaries

Keep these responsibilities conceptually separate, but do not create separate crates solely to enforce the separation:

- **CLI/orchestration:** command parsing, terminal output, exit codes, and dispatch.
- **Hearsay domain:** strict schemas, relationship semantics, controller policy rules, proposal/approval rules, and verification results.
- **KERIOX adapter:** all KERIOX-specific event generation, KEL handling, witness/OOBI behavior, signing integration, and receipt verification.
- **Storage:** home-directory layout, aliases, records, contacts, workflow files, and key persistence.
- **Bundle handling:** deterministic workflow/proof packaging and safe bundle reading.

The most important boundary is between **Hearsay semantics** and **KERIOX**. Hearsay-specific rules such as controller approval policy and the `knows` record must not be buried in KERIOX-specific code. Conversely, command handlers should not directly manipulate low-level KERIOX structures when the adapter can encapsulate them.

Do not over-engineer module boundaries. Start with a small number of source files and split them only when doing so improves clarity.

---

## 9. Local state layout

The `--home` argument selects an isolated participant state root.

Example:

```text
.demo/theo/
.demo/zarinah/
.demo/george/
.demo/verifier/
```

Inside each home:

```text
<home>/
├── config.json
├── keri/
│   ├── theo/
│   │   ├── db/
│   │   ├── priv_key
│   │   ├── next_priv_key
│   │   └── id
│   └── embassy/
│       ├── group_id
│       ├── member_alias
│       └── participants
├── contacts/
│   └── <aid>.json
├── records/
│   └── <said>.json
├── envelopes/
│   └── <said>.cesr
├── organizations/
│   └── embassy.json
├── proposals/
│   └── <said>.json
└── proofs/
    └── <said>.hsy
```

### 9.1 File permissions

Because upstream `KeriStore` writes plaintext seed material:

- create the home directory with mode `0700` on Unix;
- set `priv_key` and `next_priv_key` to mode `0600` after every write;
- refuse to run if key files are group- or world-readable, unless `--allow-insecure-permissions` is explicitly supplied;
- print a one-time warning that the local prototype does not encrypt keys at rest;
- never copy key files into bundles or fixtures;
- Windows support is optional for the MVP, but do not claim equivalent ACL protection unless tested.

---

## 10. Network configuration

Use one shared network configuration file per participant home.

Example:

```json
{
  "schema": "hearsay.network/v1",
  "witness_threshold": 2,
  "witnesses": [
    {
      "aid": "<witness-1-aid>",
      "url": "http://127.0.0.1:3232/"
    },
    {
      "aid": "<witness-2-aid>",
      "url": "http://127.0.0.1:3233/"
    },
    {
      "aid": "<witness-3-aid>",
      "url": "http://127.0.0.1:3234/"
    }
  ],
  "watcher": {
    "aid": "<watcher-aid>",
    "url": "http://127.0.0.1:3235/"
  }
}
```

The infrastructure setup script may generate this file after reading the AIDs printed by the containers.

The Hearsay domain layer must not depend on localhost ports. Network endpoints belong only in configuration and OOBI/contact data.

---

## 11. Canonical serialization and self-addressing records

### 11.1 General rule

Every Hearsay application record must have deterministic bytes and a self-addressing identifier.

Use the Rust `said` crate already used by KERIOX with:

```text
Serialization: JSON
Digest:        Blake3-256
```

Do not hand-roll SAID derivation or canonicalization.

### 11.2 Record requirements

For every versioned record:

- define a concrete Rust struct;
- deny unknown fields during deserialization;
- serialize through one shared function;
- compute the SAID through the `said` crate;
- preserve the canonical bytes used for the SAID and signatures;
- reject records whose recomputed SAID differs;
- include a 32-byte random nonce encoded as base64url without padding where uniqueness is needed;
- store AIDs and SAIDs in their canonical CESR text forms;
- do not include local aliases in signed records;
- create checked-in golden test vectors.

### 11.3 Signed envelopes

Use `keri_sdk::signing::sign_json` or an equivalent adapter over the pinned SDK for controller invitations, acceptances, proposals, and approvals.

A signed envelope must retain:

- the canonical payload bytes;
- the CESR signature envelope;
- the signer AID derived during verification;
- a reference to the signer's KEL state when applicable.

The verifier must resolve or import the signer's KEL before verifying a CESR envelope.

---

## 12. Application record schemas

The examples below are semantic shapes. The implementation must use strongly typed Rust structs and the shared SAID serializer.

### 12.1 `KnowsV1`

This is the only attestation schema in the MVP.

```json
{
  "schema": "hearsay.knows/v1",
  "said": "<self-addressing identifier>",
  "issuer": "<individual or organization AID>",
  "subject": "<individual AID>",
  "nonce": "<32 random bytes, base64url-no-pad>"
}
```

Rules:

- `issuer` may be an individual AID or an organization AID;
- `subject` must be an individual AID;
- issuer and subject must not be equal;
- there are no notes, scores, contexts, dates, expiration fields, or confidence fields;
- the record is active only according to supplied lifecycle evidence;
- the record's SAID is anchored in an interaction event issued by the `issuer` AID.

### 12.2 `RevocationV1`

```json
{
  "schema": "hearsay.revocation/v1",
  "said": "<self-addressing identifier>",
  "issuer": "<same issuer AID as the target>",
  "target": "<KnowsV1 SAID>",
  "nonce": "<32 random bytes, base64url-no-pad>"
}
```

Rules:

- `issuer` must equal the target attestation's issuer;
- the revocation SAID must be anchored by that issuer;
- an individual issuer authorizes its own revocation;
- an organization issuer requires the current Hearsay controller approvals;
- revocation does not delete the original record.

### 12.3 `ControllerInvitationV1`

```json
{
  "schema": "hearsay.controller-invitation/v1",
  "said": "<self-addressing identifier>",
  "organization": "<Embassy AID>",
  "inviter": "<Theo AID>",
  "invitee": "<Zarinah AID>",
  "current_controller_set": "<ControllerSetV1 SAID>",
  "proposed_controllers": ["<Theo AID>", "<Zarinah AID>"],
  "approval_threshold": 2,
  "nonce": "<32 random bytes, base64url-no-pad>"
}
```

Rules:

- signed by Theo's individual AID;
- organization must currently have only Theo in its controller set;
- exactly one new controller is supported;
- proposed controller ordering is authoritative for application records and key-map indexes;
- duplicate controllers are invalid;
- threshold must equal `2`.

### 12.4 `ControllerAcceptanceV1`

```json
{
  "schema": "hearsay.controller-acceptance/v1",
  "said": "<self-addressing identifier>",
  "invitation": "<ControllerInvitationV1 SAID>",
  "organization": "<Embassy AID>",
  "controller": "<Zarinah AID>",
  "controller_key_state": {
    "sequence": 0,
    "event_digest": "<Zarinah establishment-event digest>"
  },
  "nonce": "<32 random bytes, base64url-no-pad>"
}
```

Rules:

- signed by Zarinah's individual AID;
- `controller` must equal the invitation's `invitee`;
- the organization and invitation must match;
- the referenced Zarinah KEL state must be valid;
- an acceptance may be used only once.

### 12.5 `ControllerSetV1`

```json
{
  "schema": "hearsay.controller-set/v1",
  "said": "<self-addressing identifier>",
  "organization": "<Embassy AID>",
  "version": 2,
  "previous": "<previous ControllerSetV1 SAID>",
  "controllers": ["<Theo AID>", "<Zarinah AID>"],
  "approval_threshold": 2,
  "group_key_map": [
    {"index": 0, "controller": "<Theo AID>"},
    {"index": 1, "controller": "<Zarinah AID>"}
  ],
  "effective_group_event": {
    "sequence": 1,
    "event_digest": "<Embassy rotation digest>"
  },
  "invitation": "<ControllerInvitationV1 SAID>",
  "acceptance": "<ControllerAcceptanceV1 SAID>",
  "nonce": "<32 random bytes, base64url-no-pad>"
}
```

Initial organization creation also produces a version-1 controller set containing only Theo and an approval threshold of `1`.

Rules:

- the organization AID remains unchanged between versions;
- version increments by one;
- exactly two controllers are supported in version 2;
- the invitation and acceptance signatures must verify;
- the referenced group rotation must be valid and witnessed;
- the controller set SAID must be anchored by a later Embassy interaction event;
- after version 2 is effective, all Hearsay organization actions require both listed controllers.

### 12.6 `OrganizationActionProposalV1`

```json
{
  "schema": "hearsay.organization-action-proposal/v1",
  "said": "<self-addressing identifier>",
  "organization": "<Embassy AID>",
  "controller_set": "<current ControllerSetV1 SAID>",
  "action": {
    "kind": "issue-personally-known",
    "record": "<KnowsV1 SAID>"
  },
  "candidate_event_digest": "<digest of exact candidate Embassy interaction event bytes>",
  "proposer": "<Theo or Zarinah AID>",
  "nonce": "<32 random bytes, base64url-no-pad>"
}
```

For revocation, `kind` is `revoke-personally-known` and `record` refers to the `RevocationV1` SAID.

Rules:

- proposal includes or is bundled with the exact canonical application-record bytes;
- proposal includes or is bundled with the exact candidate KERI event bytes;
- the candidate event must anchor the application record SAID;
- the candidate event prefix must be the organization AID;
- proposal must reference the current controller set;
- proposer signs the proposal using the proposer's individual AID.

### 12.7 `ControllerApprovalV1`

```json
{
  "schema": "hearsay.controller-approval/v1",
  "said": "<self-addressing identifier>",
  "proposal": "<OrganizationActionProposalV1 SAID>",
  "organization": "<Embassy AID>",
  "controller_set": "<ControllerSetV1 SAID>",
  "controller": "<Theo or Zarinah AID>",
  "decision": "approve",
  "nonce": "<32 random bytes, base64url-no-pad>"
}
```

Rules:

- signed by the `controller` individual AID;
- exactly one approval per controller per proposal;
- the controller must exist in the referenced controller set;
- approvals for a different proposal or controller-set version are invalid;
- a proposal is executable only when the number of distinct valid approvals reaches `approval_threshold`;
- for the MVP, the only executable two-controller proposal has approvals from both Theo and Zarinah.

---

## 13. Proof and workflow bundles

Use a ZIP container with the extension `.hsy`. Do not depend on ZIP entry ordering for security. Every security-relevant object inside the bundle is independently content-addressed or signed.

### 13.1 Bundle layout

```text
manifest.json
records/<said>.json
envelopes/<said>.cesr
keri/events/<digest>.cesr
contacts/<aid>.json
receipts/<aid>/<sequence>.cesr
```

### 13.2 `manifest.json`

The manifest is an index, not a trusted signature object.

```json
{
  "schema": "hearsay.bundle/v1",
  "kind": "organization-attestation-proof",
  "root_record": "<KnowsV1 SAID>",
  "files": [
    {"path": "records/<said>.json", "sha256": "<hex>"}
  ]
}
```

The bundle reader must:

- reject absolute paths and `..` traversal;
- limit uncompressed size and file count;
- verify every listed file hash;
- reject duplicate paths;
- reject unknown required schema versions;
- never extract files outside a temporary sandbox.

### 13.3 Bundle kinds

Support:

- `contact`;
- `challenge`;
- `challenge-response`;
- `controller-invitation`;
- `controller-acceptance`;
- `organization-action-proposal`;
- `controller-approval`;
- `individual-attestation-proof`;
- `organization-attestation-proof`;
- `revocation-proof`.

The same bundle library should support all kinds.

---

## 14. KERI and KERIOX operations

### 14.1 Individual inception

For each individual:

1. Generate a current Ed25519 seed.
2. Generate an independent next Ed25519 seed.
3. Create a transferable inception event with the three witnesses and witness threshold two.
4. Sign and finalize the inception event.
5. Notify all witnesses.
6. Query witness mailboxes until receipts are collected or a bounded retry policy fails.
7. Persist the AID, Redb state, current seed, and next seed.
8. Confirm that a fresh local controller can obtain and validate the KEL.

Use `KeriStore::create` or `create_with_seeds` as the baseline.

### 14.2 Individual rotation and pre-rotation

To rotate an individual:

1. Load the stored next seed.
2. Generate a brand-new future next seed.
3. Construct the rotation that reveals the previously committed next public key and commits to the new future next key.
4. Sign with the key required by KERIOX's rotation API.
5. Publish and collect receipts.
6. Only after successful publication and local validation, atomically promote `next_priv_key` to `priv_key` and persist the new next seed.
7. Crash before step 6 must not corrupt the previous usable state.

Add a journal or temporary file around the persistence update. `KeriStore::save_rotation` is not by itself a transaction boundary for the complete operation.

### 14.3 Contact and OOBI resolution

A contact bundle contains:

- the individual's AID;
- witness OOBIs or endpoint information;
- watcher information if required;
- no private data.

Importing a contact must:

- validate its schema;
- resolve the AID's KEL;
- validate inception and subsequent events;
- validate the witness receipt tally;
- store the contact by AID.

### 14.4 Individual interaction-event anchoring

To issue Theo's `knows` attestation:

1. Build canonical `KnowsV1` bytes.
2. Compute and verify its SAID.
3. Save the record in the local content-addressed record store.
4. Generate a Theo interaction event anchoring the record SAID.
5. Sign with Theo's applicable key.
6. Finalize and notify witnesses.
7. Collect at least two witness receipts.
8. Build a proof bundle.

Use `Identifier::anchor`, `finalize_anchor`, and witness notification helpers where possible.

### 14.5 Initial Embassy creation

Create a stable group AID with Theo as its only initial participant and a KERI signing threshold of `1`.

Create and anchor `ControllerSetV1` version 1:

```text
controllers: [Theo]
approval_threshold: 1
```

The organization's local alias is `embassy`, but only the group AID is authoritative.

### 14.6 Adding Zarinah while keeping the same Embassy AID

This is the most important KERIOX integration spike.

Required semantic result:

```text
Before:
  Embassy AID: E...
  Hearsay controllers: [Theo]

After:
  Embassy AID: same E...
  Hearsay controllers: [Theo, Zarinah]
  Hearsay approval threshold: 2
  KERI group threshold: 1
```

Required steps:

1. Theo creates and signs `ControllerInvitationV1`.
2. Zarinah verifies the invitation and Embassy history.
3. Zarinah creates and signs `ControllerAcceptanceV1`.
4. Theo verifies Zarinah's acceptance and KEL state.
5. The adapter retrieves the current Embassy group state.
6. Construct a valid Embassy rotation that retains the same group prefix and adds a controller-contributed key for Zarinah.
7. The rotation may retain a KERI signing threshold of `1`.
8. Theo performs the KERI signature needed to authorize the rotation from the old group state.
9. Publish the rotation and collect the witness receipt tally.
10. Create `ControllerSetV1` version 2, referring to the invitation, acceptance, and effective rotation event.
11. Anchor the controller-set SAID in an Embassy interaction event.
12. Persist the organization metadata in both Theo's and Zarinah's local homes.
13. A fresh verifier must derive the same Embassy AID and validate the controller-set transition.

Implementation notes:

- use KERIOX low-level `event_generator::rotate` and state APIs if a high-level group-rotation helper is unavailable;
- do not change the Embassy AID;
- do not simulate controller addition solely by editing a local JSON file;
- Zarinah's signed acceptance is mandatory even though the KERI threshold is `1`;
- the exact key contribution strategy must be covered by integration tests and documented in code;
- if a KERIOX helper assumes a participant key index that does not fit the new-controller case, assemble and validate the indexed signature through lower-level KERIOX APIs rather than weakening the Hearsay acceptance requirement.

### 14.7 Organization interaction-event anchoring

To issue an Embassy `knows` record:

1. Build `KnowsV1` with issuer set to the Embassy AID and subject set to George's AID.
2. Compute and persist its SAID.
3. Build the exact Embassy interaction event anchoring the record SAID.
4. Build `OrganizationActionProposalV1` referencing the exact event digest and current controller set.
5. Theo signs a `ControllerApprovalV1` over the proposal.
6. Zarinah signs a `ControllerApprovalV1` over the same proposal.
7. The finalizer verifies both individual approval envelopes.
8. Only then may one controller sign and publish the KERI group interaction event.
9. Collect witness receipts.
10. Build an organization-attestation proof bundle containing the record, proposal, both approvals, controller set, effective controller-change evidence, KERI event, and relevant contact/OOBI data.

The final KERI event may satisfy a threshold of `1`. Hearsay validity additionally requires both application approvals.

---

## 15. CLI contract

### 15.1 Global options

```text
hearsay [--home PATH] [--config PATH] [--json] [--verbose] <command>
```

Defaults:

```text
--home   $HEARSAY_HOME or ~/.hearsay
--config <home>/config.json
```

All commands must support `--json` with stable machine-readable output.

### 15.2 Identity commands

```bash
hearsay identity create --alias theo
hearsay identity show --alias theo
hearsay identity rotate --alias theo
hearsay identity export-contact --alias george --out george.contact.hsy
hearsay identity import-contact george.contact.hsy
hearsay identity verify <AID>
```

### 15.3 Challenge commands

```bash
hearsay challenge create <GEORGE_AID> --out george.challenge.hsy
hearsay challenge respond george.challenge.hsy --alias george --out george.response.hsy
hearsay challenge verify george.challenge.hsy george.response.hsy
```

Challenge payload requirements:

- 32-byte random nonce;
- challenger AID;
- expected responder AID;
- challenge SAID;
- no reusable static response;
- response signs the exact challenge SAID and nonce.

### 15.4 Organization commands

```bash
hearsay org create embassy --controller theo
hearsay org show embassy

hearsay org controller invite embassy \
  --controller <ZARINAH_AID> \
  --out zarinah-controller-invite.hsy

hearsay org controller accept zarinah-controller-invite.hsy \
  --alias zarinah \
  --out zarinah-controller-acceptance.hsy

hearsay org controller finalize embassy \
  zarinah-controller-invite.hsy \
  zarinah-controller-acceptance.hsy \
  --out embassy-controller-addition-proof.hsy
```

### 15.5 Individual attestation commands

```bash
hearsay attest knows <GEORGE_AID> \
  --issuer theo \
  --out theo-knows-george.hsy

hearsay attest revoke theo-knows-george.hsy \
  --issuer theo \
  --out theo-revokes-george.hsy
```

### 15.6 Organization attestation commands

```bash
hearsay org attest propose embassy knows <GEORGE_AID> \
  --proposer theo \
  --out embassy-knows-george.proposal.hsy

hearsay proposal approve embassy-knows-george.proposal.hsy \
  --controller theo \
  --out theo.approval.hsy

hearsay proposal approve embassy-knows-george.proposal.hsy \
  --controller zarinah \
  --out zarinah.approval.hsy

hearsay proposal finalize embassy-knows-george.proposal.hsy \
  theo.approval.hsy \
  zarinah.approval.hsy \
  --finalizer zarinah \
  --out embassy-knows-george.hsy
```

Organization revocation uses the same proposal/approval/finalize flow:

```bash
hearsay org attest revoke-propose embassy embassy-knows-george.hsy \
  --proposer theo \
  --out revoke.proposal.hsy
```

### 15.7 Verification commands

```bash
hearsay verify attestation theo-knows-george.hsy
hearsay verify attestation embassy-knows-george.hsy
hearsay verify controller-set embassy-controller-addition-proof.hsy
hearsay verify revocation embassy-knows-george.hsy revoke-embassy-knows-george.hsy
```

### 15.8 Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 2 | CLI usage error |
| 10 | Invalid schema or malformed bundle |
| 20 | Cryptographic or semantic verification failure |
| 30 | Witness or watcher unavailable / insufficient receipt tally |
| 40 | Action valid but pending required approvals |
| 50 | Stale controller set, conflicting event, or replay |
| 60 | Insecure key-file permissions |
| 70 | Unsupported MVP feature |

---

## 16. Complete demonstration flow

The repository must include `demo/complete-demo.sh`. It must stop on the first error and print each high-level phase.

### Phase A: reset and start infrastructure

```bash
./demo/reset-demo.sh
docker compose -f infrastructure/docker-compose.yml up -d
```

Wait for all required health checks. Generate `.demo/network.json`.

### Phase B: create individual AIDs

```bash
hearsay --home .demo/theo    identity create --alias theo
hearsay --home .demo/zarinah identity create --alias zarinah
hearsay --home .demo/george  identity create --alias george
```

Assert that every identity has at least two valid witness receipts.

### Phase C: create the Embassy

```bash
hearsay --home .demo/theo org create embassy --controller theo
```

Assert:

- Embassy AID exists;
- it differs from Theo's AID;
- controller-set version 1 names Theo only;
- receipt tally is satisfied.

### Phase D: invite and add Zarinah

```bash
hearsay --home .demo/theo org controller invite embassy \
  --controller "$ZARINAH_AID" \
  --out .demo/zarinah-controller-invite.hsy

hearsay --home .demo/zarinah org controller accept \
  .demo/zarinah-controller-invite.hsy \
  --alias zarinah \
  --out .demo/zarinah-controller-acceptance.hsy

hearsay --home .demo/theo org controller finalize embassy \
  .demo/zarinah-controller-invite.hsy \
  .demo/zarinah-controller-acceptance.hsy \
  --out .demo/embassy-controller-addition-proof.hsy
```

Assert:

- Embassy AID is unchanged;
- controller-set version 2 lists Theo and Zarinah;
- Hearsay approval threshold is two;
- invitation and acceptance signatures verify;
- the effective group rotation is valid and witnessed.

### Phase E: prove George controls his AID

```bash
hearsay --home .demo/george identity export-contact \
  --alias george --out .demo/george.contact.hsy

hearsay --home .demo/theo identity import-contact .demo/george.contact.hsy

hearsay --home .demo/theo challenge create "$GEORGE_AID" \
  --out .demo/george.challenge.hsy

hearsay --home .demo/george challenge respond \
  .demo/george.challenge.hsy --alias george \
  --out .demo/george.response.hsy

hearsay --home .demo/theo challenge verify \
  .demo/george.challenge.hsy .demo/george.response.hsy
```

### Phase F: Theo personally knows George

```bash
hearsay --home .demo/theo attest knows "$GEORGE_AID" \
  --issuer theo --out .demo/theo-knows-george.hsy
```

### Phase G: the Embassy personally knows George

```bash
hearsay --home .demo/theo org attest propose embassy knows \
  "$GEORGE_AID" --proposer theo \
  --out .demo/embassy-knows-george.proposal.hsy

hearsay --home .demo/theo proposal approve \
  .demo/embassy-knows-george.proposal.hsy \
  --controller theo --out .demo/theo.approval.hsy

hearsay --home .demo/zarinah proposal approve \
  .demo/embassy-knows-george.proposal.hsy \
  --controller zarinah --out .demo/zarinah.approval.hsy

hearsay --home .demo/zarinah proposal finalize \
  .demo/embassy-knows-george.proposal.hsy \
  .demo/theo.approval.hsy \
  .demo/zarinah.approval.hsy \
  --finalizer zarinah \
  --out .demo/embassy-knows-george.hsy
```

Before finalization, the demo must also attempt finalization with only Theo's approval and assert exit code `40`.

George performs no command in this phase.

### Phase H: verify from a clean state

```bash
rm -rf .demo/verifier
mkdir -p .demo/verifier
cp .demo/network.json .demo/verifier/config.json

hearsay --home .demo/verifier verify attestation \
  .demo/theo-knows-george.hsy

hearsay --home .demo/verifier verify controller-set \
  .demo/embassy-controller-addition-proof.hsy

hearsay --home .demo/verifier verify attestation \
  .demo/embassy-knows-george.hsy
```

### Phase I: rotate Theo

```bash
hearsay --home .demo/theo identity rotate --alias theo
rm -rf .demo/verifier
mkdir -p .demo/verifier
cp .demo/network.json .demo/verifier/config.json
hearsay --home .demo/verifier verify attestation \
  .demo/theo-knows-george.hsy
```

The old attestation must remain valid under Theo's historical key state.

### Phase J: revoke the Embassy attestation

Create a revocation proposal, obtain both approvals, finalize it, and then run:

```bash
hearsay --home .demo/verifier verify revocation \
  .demo/embassy-knows-george.hsy \
  .demo/embassy-revokes-george.hsy
```

Expected semantic output:

```text
Historical attestation: cryptographically valid
Supplied lifecycle status: revoked
Revocation issuer: Embassy
Hearsay approvals: 2 of 2 valid
```

---

## 17. Verification algorithms

### 17.1 Verify an individual attestation

Given an individual-attestation proof bundle:

1. Validate the bundle container and file hashes.
2. Parse `KnowsV1`; reject unknown schema or fields.
3. Recompute the record SAID.
4. Resolve and validate the issuer KEL.
5. Validate the issuer's witness receipt tally for the anchoring interaction event.
6. Confirm that the interaction event prefix equals `record.issuer`.
7. Confirm that the event contains a digest seal for the record SAID.
8. Resolve and validate the subject AID inception or supplied contact evidence.
9. Report the attestation as cryptographically valid.
10. Report lifecycle status only from supplied revocation evidence. Without it, say `revocation status not established by supplied evidence`.

### 17.2 Verify an organization controller set

1. Validate the controller-set record and SAID.
2. Resolve the organization KEL.
3. Confirm the organization prefix is stable across inception and rotation.
4. Verify the referenced rotation event and receipt tally.
5. Verify the prior controller-set record.
6. Verify Theo's invitation envelope.
7. Verify Zarinah's acceptance envelope.
8. Confirm invitation and acceptance refer to the same organization and invitee.
9. Confirm version and previous references are consistent.
10. Confirm the controller-set SAID is anchored by the organization.
11. Record the current Hearsay controllers and approval threshold.

### 17.3 Verify an organization attestation

1. Perform all individual record and anchor checks applicable to `KnowsV1`.
2. Resolve and validate the organization KEL and witness receipts.
3. Validate the referenced current `ControllerSetV1`.
4. Validate the proposal SAID and proposer's signature.
5. Recompute the exact candidate KERI event digest.
6. Confirm the candidate event anchors the record SAID and uses the organization prefix.
7. Validate each `ControllerApprovalV1` and CESR envelope.
8. Deduplicate approvals by controller AID.
9. Confirm every approving controller appears in the referenced controller set.
10. Confirm the number of distinct approvals reaches the Hearsay threshold.
11. For version 2, require Theo and Zarinah specifically.
12. Confirm the executed KERI event matches the proposal's candidate event digest.
13. Confirm the executed event is present in the organization KEL and has sufficient witness receipts.
14. Do not accept a KERI-valid event lacking the Hearsay approval set.

### 17.4 Verify a revocation

1. Verify the target attestation independently.
2. Validate `RevocationV1` and its SAID.
3. Confirm `revocation.issuer == target.issuer`.
4. Confirm the revocation SAID is anchored by the same issuer.
5. For an organization issuer, verify the proposal and both controller approvals.
6. Report the target as historically valid and revoked according to supplied evidence.

---

## 18. User stories and acceptance criteria

### US-01: Create an individual identity

**As a new user, I can create a stable cryptographic identity.**

Acceptance criteria:

- a transferable AID is created;
- current and next private seeds are persisted;
- the inception event commits to the next key;
- three witnesses are configured;
- at least two receipts are validated;
- private seeds are not printed;
- the command works again only by loading existing state, not by silently replacing the AID.

### US-02: Rotate an individual identity

**As an identity controller, I can rotate to the previously committed next key.**

Acceptance criteria:

- the AID remains unchanged;
- the new current key matches the prior next commitment;
- a new next commitment is created;
- receipt tally is satisfied;
- the local key store is atomically advanced;
- older valid signatures remain verifiable.

### US-03: Exchange and verify a contact

**As Theo, I can import George's contact and validate his KEL.**

Acceptance criteria:

- George exports no private material;
- Theo resolves George's KEL;
- invalid or insufficiently receipted histories fail;
- aliases are not treated as identity proof.

### US-04: Prove current control

**As Theo, I can challenge George to prove current control of George's AID.**

Acceptance criteria:

- challenge uses a fresh random nonce;
- George signs the exact challenge;
- Theo verifies against George's current valid KEL state;
- a response for another challenge or AID fails.

### US-05: Issue an individual personally-known attestation

**As Theo, I can attest that I personally know George.**

Acceptance criteria:

- the record uses only the approved schema;
- it refers to George's AID, not a public key;
- its SAID is anchored by Theo;
- witness tally is satisfied;
- a fresh verifier validates it.

### US-06: Create an organization

**As Theo, I can create the Embassy as an identity separate from me.**

Acceptance criteria:

- Embassy has a stable group AID;
- Embassy AID differs from Theo's AID;
- controller-set version 1 lists only Theo;
- no membership concept is created.

### US-07: Invite a second controller

**As Theo, I can invite Zarinah to control the Embassy.**

Acceptance criteria:

- invitation is signed by Theo;
- it names exact organization and invitee AIDs;
- it proposes the two-controller set and approval threshold two;
- mutation invalidates the signature.

### US-08: Accept controller responsibility

**As Zarinah, I can explicitly accept Theo's invitation.**

Acceptance criteria:

- acceptance is signed by Zarinah;
- it refers to the exact invitation;
- an acceptance by another AID fails;
- an acceptance cannot be replayed for another organization.

### US-09: Finalize controller addition

**As Theo, I can finalize Zarinah's addition while keeping the Embassy AID stable.**

Acceptance criteria:

- a valid KERI rotation is created;
- the Embassy AID does not change;
- witness tally is satisfied;
- controller-set version 2 is anchored;
- both invitation and acceptance verify;
- Hearsay policy is two approvals;
- KERI threshold may be one and is reported honestly.

### US-10: Propose an Embassy attestation

**As Theo, I can propose that the Embassy say George is personally known to it.**

Acceptance criteria:

- proposal binds exact record SAID, event digest, organization AID, and controller set;
- Theo's proposal signature verifies;
- proposal cannot be edited after signing.

### US-11: Approve an Embassy attestation

**As each controller, Theo and Zarinah can approve the exact proposal.**

Acceptance criteria:

- each approval is signed by that controller's individual AID;
- duplicate controller approvals count once;
- an approval for another proposal fails;
- George provides no approval.

### US-12: Finalize only with all Hearsay approvals

**As a finalizer, I can publish the Embassy event only after both approvals exist.**

Acceptance criteria:

- one approval returns pending and does not publish;
- both valid approvals permit finalization;
- the KERI event exactly matches the proposal;
- witness tally is satisfied;
- a Hearsay verifier rejects a KERI-valid event with missing approvals.

### US-13: Verify from clean state

**As an independent verifier, I can validate the result without participant secrets.**

Acceptance criteria:

- verifier home starts empty;
- no participant Redb database is copied into it;
- verifier resolves or imports required KEL data;
- it validates record SAIDs, anchors, receipts, controller set, proposal, and approvals;
- it never needs a private key.

### US-14: Revoke an attestation

**As an issuer, I can revoke my prior attestation.**

Acceptance criteria:

- individual revocation requires the individual issuer;
- organization revocation requires both current Hearsay controller approvals;
- target history remains visible;
- verifier reports historical validity and supplied revoked status.

---

## 19. Test plan

### 19.1 Unit tests

Test:

- deterministic serialization;
- SAID golden vectors;
- strict unknown-field rejection;
- nonce validation;
- AID and SAID parsing;
- controller-set version rules;
- proposal and approval matching;
- approval deduplication;
- bundle path traversal defenses;
- bundle size limits;
- exit-code mapping.

### 19.2 KERIOX adapter tests

Test:

- individual inception with next commitment;
- receipt collection from two of three witnesses;
- individual rotation;
- interaction-event anchoring;
- group inception with one controller;
- group rotation adding a second key while preserving the group AID;
- group interaction event after controller addition;
- KEL reconstruction in a fresh Redb store;
- historical signature validation after rotation.

### 19.3 Controller-addition integration test

Create a dedicated test named:

```text
controller_addition_preserves_organization_aid
```

It must prove:

1. Theo individual AID exists.
2. Zarinah individual AID exists.
3. Embassy group AID is created with Theo.
4. Theo's invitation verifies.
5. Zarinah's acceptance verifies.
6. A valid group rotation adds Zarinah's key.
7. Embassy AID before and after is identical.
8. Controller-set version 2 is anchored.
9. A fresh verifier reconstructs the result.
10. The test clearly records that KERI threshold is one while Hearsay approval threshold is two.

### 19.4 Adversarial tests

The verifier must reject:

- changed application-record bytes with the old SAID;
- changed proposal bytes after approval;
- an event anchoring a different SAID;
- an event issued by the wrong AID;
- an approval signed by a non-controller;
- two approvals from Theo counted as two controllers;
- an approval referencing a stale controller set;
- a proposal with only one valid approval;
- an organization event that is KERI-valid but lacks Hearsay approval evidence;
- fewer than two witness receipts;
- a receipt for a different event digest;
- a malformed or duplicated KEL event;
- a challenge response for the wrong nonce;
- a controller acceptance for another invitation;
- a revocation by George of Theo's statement;
- a revocation by only one Embassy controller;
- a ZIP-slip proof bundle;
- oversized or recursively nested bundles.

### 19.5 CI

CI must run:

1. formatting and linting;
2. unit tests;
3. deterministic schema vectors;
4. Docker-based integration tests with local KERIOX infrastructure;
5. the complete demo in non-interactive mode;
6. a fresh-verifier run.

Do not require external internet access during tests after dependencies and container images are cached.

---

## 20. Error handling and observability

### 20.1 Human-readable errors

Errors must identify the failed layer:

```text
Schema error: controller approval references a different proposal.
KERI error: witness receipt tally is 1; required tally is 2.
Policy error: Embassy action has 1 valid controller approval; requires 2.
State error: controller-set version is stale.
```

Do not collapse every failure into `verification failed`.

### 20.2 Structured output

`--json` errors should use:

```json
{
  "ok": false,
  "code": "POLICY_INSUFFICIENT_APPROVALS",
  "message": "Embassy action has 1 valid controller approval; requires 2.",
  "details": {
    "organization": "<AID>",
    "required": 2,
    "valid": 1
  }
}
```

### 20.3 Logging

- default logs are concise;
- `--verbose` prints KERI sequence numbers, event digests, receipt counts, and policy evaluation;
- never log seeds, raw private keys, or secret file contents;
- avoid logging complete CESR blobs unless `RUST_LOG=trace` and a separate explicit unsafe debug flag are both enabled;
- unsafe debug mode must print a warning.

---

## 21. Security limitations of the MVP

The README and verifier output must be explicit about these limitations.

1. **Keys are not production-protected.** Upstream KERIOX persistence stores seed strings in local files. File permissions reduce exposure but do not provide encrypted custody.
2. **KERI threshold is not two.** The Embassy's KERI group event threshold may be one. Hearsay adds a separate two-approval rule.
3. **Bypass is possible outside Hearsay.** A controller able to use raw KERIOX APIs may create a KERI-valid Embassy event alone. Hearsay verifiers reject it if the required application approvals are absent.
4. **No automatic global revocation discovery.** Current lifecycle status is established from supplied evidence, not from a complete hosted record index.
5. **Witness independence is not guaranteed.** Three local containers improve protocol coverage and availability but are not three independent operators.
6. **Personally known is an assertion.** The system proves who made the statement, not whether it is objectively true.
7. **No legal identity proof.** An AID does not prove a legal name, unique humanity, or government identity.
8. **No privacy layer.** Proof bundles disclose their records and participating AIDs to recipients.
9. **No production recovery design.** Pre-rotation is implemented, but secure backup and disaster recovery are not complete product features.

---

## 22. Implementation order

Implement in this order. Do not start with the full CLI surface.

### Milestone 1: Infrastructure and pinned KERIOX build

Deliver:

- pinned KERIOX dependency;
- Compose infrastructure;
- generated network configuration;
- health checks;
- one KERIOX smoke test.

Exit criterion: one local identifier can incept and obtain two witness receipts.

### Milestone 2: Individual identity and storage

Deliver:

- `identity create`, `show`, and `verify`;
- KeriStore wrapper;
- permission checks;
- fresh-state KEL resolution.

Exit criterion: Theo, Zarinah, and George can be created in separate homes.

### Milestone 3: Rotation and challenge-response

Deliver:

- atomic individual rotation;
- contact bundles;
- challenge create/respond/verify.

Exit criterion: Theo validates George's live signature and Theo rotates successfully.

### Milestone 4: Individual attestation

Deliver:

- SAID schemas;
- record store;
- individual interaction anchor;
- proof bundle;
- fresh verification.

Exit criterion: Theo's `knows` proof verifies from an empty home.

### Milestone 5: Embassy inception

Deliver:

- group AID inception with Theo;
- controller-set version 1;
- organization persistence.

Exit criterion: Embassy AID is stable, distinct, and witnessed.

### Milestone 6: Add Zarinah

Deliver:

- invitation and acceptance envelopes;
- low-level group rotation;
- controller-set version 2;
- fresh verification.

Exit criterion: the controller-addition integration test passes.

### Milestone 7: Organization attestation approvals

Deliver:

- proposal and approval records;
- two-approval policy engine;
- organization interaction anchor;
- organization proof verifier.

Exit criterion: one approval cannot finalize; two approvals can; George does nothing.

### Milestone 8: Revocation and complete demo

Deliver:

- individual revocation;
- organization revocation with two approvals;
- complete demo script;
- security-limit documentation.

Exit criterion: all user stories and adversarial tests pass.

---

## 23. Definition of done

The MVP is complete only when all items below are true.

- [ ] The Rust package builds from a clean checkout.
- [ ] KERIOX is pinned to the approved commit.
- [ ] The local infrastructure starts with one command.
- [ ] Theo, Zarinah, and George receive stable transferable AIDs.
- [ ] Every inception has a next-key commitment.
- [ ] Witness receipt tally is two of three.
- [ ] Contact and challenge-response flows work.
- [ ] Theo can issue `KnowsV1` about George.
- [ ] Embassy has a distinct stable group AID.
- [ ] Theo can invite Zarinah.
- [ ] Zarinah must sign an acceptance.
- [ ] The Embassy AID survives the controller-addition rotation.
- [ ] Controller-set version 2 names Theo and Zarinah.
- [ ] Hearsay approval threshold is two.
- [ ] The CLI clearly reports that KERI threshold may remain one.
- [ ] Theo and Zarinah both sign the exact Embassy attestation proposal.
- [ ] One approval cannot finalize the action.
- [ ] Two approvals can finalize the action.
- [ ] George performs no approval action.
- [ ] A fresh verifier validates the organization attestation.
- [ ] A KERI-valid organization event without Hearsay approvals is rejected by Hearsay.
- [ ] Theo can rotate and old attestations remain valid.
- [ ] Individual and organization revocations verify from supplied evidence.
- [ ] No private seed appears in output, logs, bundles, or fixtures.
- [ ] Key-file permission checks are implemented.
- [ ] The complete demo runs non-interactively in CI.
- [ ] README documents all MVP security limitations.
- [ ] `THIRD_PARTY_NOTICES.md` records the KERIOX license and pin.

---

## 24. Expected verifier output

A successful organization-attestation verification should resemble:

```text
Hearsay verification: VALID

Record
  Type: knows
  Issuer: Embassy (E...)
  Subject: George (E...)
  Record SAID: E...

KERI
  Organization KEL: valid
  Anchor event: sequence 2, digest E...
  Witness receipts: 2 of 3 required, 3 found
  KERI group threshold at event: 1

Hearsay governance
  Controller set: version 2
  Controllers: Theo, Zarinah
  Required approvals: 2
  Valid approvals: 2
  Proposal-event binding: valid

Meaning
  The Embassy asserted that George is personally known to it.
  George did not approve or countersign this assertion.

Lifecycle
  Revocation status: not established by supplied evidence
```

A one-approval attempt should resemble:

```text
Hearsay action: PENDING
Valid controller approvals: 1
Required controller approvals: 2
Missing approval: Zarinah
No organization KERI event was published.
```

---

## 25. Upstream references

Use these sources when implementing the KERIOX adapter:

1. KERIOX repository and architecture:  
   https://github.com/THCLab/keriox

2. Pinned KERIOX commit:  
   https://github.com/THCLab/keriox/commit/ddcd2aba2de6199ec776ea5b1affdf5819dca410

3. KERIOX SDK identifier API:  
   https://github.com/THCLab/keriox/blob/ddcd2aba2de6199ec776ea5b1affdf5819dca410/keriox_sdk/src/identifier.rs

4. KERIOX SDK compound operations, including group operations:  
   https://github.com/THCLab/keriox/blob/ddcd2aba2de6199ec776ea5b1affdf5819dca410/keriox_sdk/src/operations.rs

5. KERIOX SDK persistent store:  
   https://github.com/THCLab/keriox/blob/ddcd2aba2de6199ec776ea5b1affdf5819dca410/keriox_sdk/src/store.rs

6. KERIOX SDK arbitrary signing helpers:  
   https://github.com/THCLab/keriox/blob/ddcd2aba2de6199ec776ea5b1affdf5819dca410/keriox_sdk/src/signing.rs

7. KERIOX group mechanics:  
   https://github.com/THCLab/keriox/blob/ddcd2aba2de6199ec776ea5b1affdf5819dca410/components/controller/src/identifier/mechanics/group.rs

8. KERIOX KEL and rotation mechanics:  
   https://github.com/THCLab/keriox/blob/ddcd2aba2de6199ec776ea5b1affdf5819dca410/components/controller/src/identifier/mechanics/kel_managing.rs

9. KERIOX multisig integration test:  
   https://github.com/THCLab/keriox/blob/ddcd2aba2de6199ec776ea5b1affdf5819dca410/keriox_tests/tests/multisig.rs

10. THCLab demo infrastructure:  
    https://github.com/THCLab/dkms-demo

11. KERI specification:  
    https://trustoverip.github.io/kswg-keri-specification/

---

## 26. Final implementation directive

Build the smallest system that proves the specified statements and governance rules. Do not broaden the schema or add product concepts because they appear useful.

The central result is:

> Theo, Zarinah, and George each control stable, pre-rotatable AIDs. Theo creates the Embassy as a separate stable group AID, invites Zarinah to become a controller, and Zarinah explicitly accepts. Theo can individually state that he personally knows George. The Embassy can make the exact same type of statement about George only after Theo and Zarinah both sign Hearsay approvals over the exact action. George does not participate in that issuance. A clean verifier validates the records, anchors, KELs, witness receipts, controller history, approvals, later rotation, and supplied revocation evidence.

Anything not needed to prove that result is outside the MVP.
