# Hearsay

Hearsay is a local Rust CLI prototype for stable KERI identities, explicit
organization governance, and personally-known attestations. It uses the
published KERIOX `0.17.13` libraries and builds its local witness image
from the matching `v0.17.13` release tag.

The current CLI can create, persist, rotate, reload, and independently verify
transferable individual identities. Every establishment event commits to an
independent next key and requires the configured receipt threshold from one or
more witnesses. The default local network uses one witness and requires its
receipt. Contact bundles and one-time challenge-response
bundles support public KEL exchange and proof of current control.

## Local network

Start the KERIOX services and generate their AID-based configuration:

```bash
docker compose -f infrastructure/docker-compose.yml up -d --build --wait --remove-orphans
./infrastructure/generate-config.sh
```

See [infrastructure/README.md](infrastructure/README.md) for service details.

## Individual identities

Each participant uses an isolated home. A network configuration may be passed
explicitly or stored as `<home>/config.json`.

```bash
cargo build

./target/debug/hearsay \
  --home .demo/theo \
  --config config/local-network.json \
  identity create --alias theo

./target/debug/hearsay \
  --home .demo/theo \
  --config config/local-network.json \
  --verbose identity show --alias theo
```

To resolve and validate an AID from an otherwise empty verifier home:

```bash
./target/debug/hearsay \
  --home .demo/verifier \
  --config config/local-network.json \
  identity verify E...
```

Rotate atomically to the previously committed next key:

```bash
./target/debug/hearsay \
  --home .demo/theo \
  --config config/local-network.json \
  identity rotate --alias theo
```

The rotation journal remains until both the witnessed KERI event and the local
current/future seed promotion succeed. Rerunning `identity rotate` completes an
interrupted promotion without generating a conflicting event.

## Contacts and current-control challenges

```bash
# George exports only public KEL, receipt, and endpoint material.
./target/debug/hearsay --home .demo/george \
  --config config/local-network.json \
  identity export-contact --alias george --out george.contact.hsy

# Theo validates and imports George's public history.
./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  identity import-contact george.contact.hsy

./target/debug/hearsay --home .demo/theo \
  challenge create "$GEORGE_AID" --out george.challenge.hsy

./target/debug/hearsay --home .demo/george \
  challenge respond george.challenge.hsy --alias george \
  --out george.response.hsy

./target/debug/hearsay --home .demo/theo \
  challenge verify george.challenge.hsy george.response.hsy
```

Challenge nonces are 32 random bytes. Responses sign the exact challenge SAID
and nonce using the responder's current establishment key; a response cannot
be reused for another challenge or AID.

## Individual personally-known attestations

After importing George's contact, Theo can issue the single supported personal
relationship:

```bash
./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  attest knows "$GEORGE_AID" --issuer theo \
  --out theo-knows-george.hsy

./target/debug/hearsay --home .demo/verifier \
  --config config/local-network.json \
  verify attestation theo-knows-george.hsy
```

The proof contains canonical `KnowsV1` bytes, validated public histories for
the issuer and subject, and the witnessed issuer interaction event anchoring
the record SAID. It contains no private key material. Without a supplied
revocation proof, verification reports that revocation status is not
established; it does not claim the record is currently unrevoked.

## Organization identity

Theo can create the Embassy as a separate, stable, witnessed KERI group AID:

```bash
./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  org create embassy --controller theo

./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  --verbose org show embassy
```

Creation also publishes and anchors a canonical `ControllerSetV1` version 1
record naming Theo as the sole controller. The organization AID is distinct
from Theo's individual AID. Both its inception and controller-set anchor are
witnessed; a fresh verifier can reconstruct the group KEL with `identity
verify <organization-aid>`.

Add Zarinah only through an invitation she explicitly accepts:

```bash
./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  org controller invite embassy --controller "$ZARINAH_AID" \
  --out zarinah-controller-invite.hsy

./target/debug/hearsay --home .demo/zarinah \
  --config config/local-network.json \
  org controller accept zarinah-controller-invite.hsy --alias zarinah \
  --out zarinah-controller-acceptance.hsy

./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  org controller finalize embassy zarinah-controller-invite.hsy \
  zarinah-controller-acceptance.hsy \
  --out embassy-controller-addition-proof.hsy

./target/debug/hearsay --home .demo/verifier \
  --config config/local-network.json \
  verify controller-set embassy-controller-addition-proof.hsy
```

The invitation is signed by Theo's current individual key; the acceptance is
signed by Zarinah's current individual key and binds her exact establishment
state. Finalization verifies both signatures before changing the group. A
used acceptance cannot be replayed. Verifying the resulting public proof also
imports the validated organization metadata into that local home, which is how
an offline controller receives the finalized version-2 state.

KERIOX requires a rotation to reveal exactly the keys committed by the prior
establishment event. Because the initial group commits only Theo's next key,
controller addition uses a witnessed preparation rotation followed by the
effective witnessed rotation whose key ordering is `[Theo, Zarinah]`. Both
events retain the Embassy prefix. A later witnessed interaction event anchors
the version-2 controller set.

## Organization personally-known attestations

An Embassy assertion is proposed as exact canonical record and KERI candidate
event bytes, then approved independently by both current controllers:

```bash
./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  org attest propose embassy knows "$GEORGE_AID" --proposer theo \
  --out embassy-knows-george.proposal.hsy

./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  proposal approve embassy-knows-george.proposal.hsy --controller theo \
  --out theo.approval.hsy

./target/debug/hearsay --home .demo/zarinah \
  --config config/local-network.json \
  proposal approve embassy-knows-george.proposal.hsy --controller zarinah \
  --out zarinah.approval.hsy

./target/debug/hearsay --home .demo/zarinah \
  --config config/local-network.json \
  proposal finalize embassy-knows-george.proposal.hsy \
  theo.approval.hsy zarinah.approval.hsy --finalizer zarinah \
  --out embassy-knows-george.hsy

./target/debug/hearsay --home .demo/verifier \
  --config config/local-network.json \
  --verbose verify attestation embassy-knows-george.hsy
```

Finalization with one valid approval exits with code `40` and publishes no KERI
event. Duplicate controller approvals never increase the tally. With both
approvals, one controller signs the exact candidate event under KERI threshold
`1`; the proof verifier separately requires both Hearsay signatures, the exact
proposal and candidate digest, the version-2 controller history, and the
configured witness receipt threshold. A KERI-valid event with one approval removed from its
proof is not a valid Hearsay organization action.

## Revocation proofs

An individual issuer can revoke only its own attestation. Verification takes
the original proof separately so it can first establish that the historical
claim was valid, then bind the revocation to that exact record SAID:

```bash
./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  attest revoke theo-knows-george.hsy --issuer theo \
  --out theo-revokes-attestation.hsy

./target/debug/hearsay --home .demo/verifier \
  --config config/local-network.json \
  verify revocation theo-knows-george.hsy theo-revokes-attestation.hsy
```

Organization revocation uses the same exact-candidate and approval protocol as
organization issuance:

```bash
./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  org attest revoke-propose embassy embassy-knows-george.hsy \
  --proposer theo --out embassy-revocation.proposal.hsy

./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  proposal approve embassy-revocation.proposal.hsy --controller theo \
  --out theo-revocation.approval.hsy

./target/debug/hearsay --home .demo/zarinah \
  --config config/local-network.json \
  proposal approve embassy-revocation.proposal.hsy --controller zarinah \
  --out zarinah-revocation.approval.hsy

./target/debug/hearsay --home .demo/theo \
  --config config/local-network.json \
  proposal finalize embassy-revocation.proposal.hsy \
  theo-revocation.approval.hsy zarinah-revocation.approval.hsy \
  --finalizer theo --out embassy-revokes-attestation.hsy

./target/debug/hearsay --home .demo/verifier \
  --config config/local-network.json \
  verify revocation embassy-knows-george.hsy \
  embassy-revokes-attestation.hsy
```

Revocation never erases or invalidates history. The verifier reports the
original attestation as cryptographically valid and its supplied lifecycle
status as revoked. Organization revocations require the same 2-of-2 Hearsay
approval policy even though the underlying KERI group threshold is `1`.

Add `--json` to any command for one machine-readable JSON document. Generated
participant state under `.demo/` and the live network configuration are
ignored by Git.

## Complete demonstration

Run the complete non-interactive story, including infrastructure reset, all
ten phases, clean-state verification, rotation, the expected one-approval
failure, and organization revocation:

```bash
./demo/complete-demo.sh
```

The script moves any existing `.demo/` into a timestamped, recoverable
temporary backup before starting; it preserves the Compose project's KERIOX
volumes. To reset only the participant state, run `./demo/reset-demo.sh`.

Run the unit suite and Docker-backed acceptance tests with:

```bash
cargo test --all-targets
./infrastructure/smoke-test.sh
```

## Security limitations

This is not production key custody. Current and next CESR private seeds are
stored unencrypted. On Unix, Hearsay creates participant homes with mode `0700`,
writes seed files with mode `0600`, and refuses to load group- or
world-readable key files unless `--allow-insecure-permissions` is explicitly
provided. Seeds are never included in command output, bundles, or fixtures.

The default witness is a local container and therefore a single availability
and observation point. Deployments can configure additional witnesses and a
receipt threshold between one and the number configured. A multi-witness setup
only provides operational independence when those witnesses are run by
independent operators.

The Embassy KERI group signing threshold is `1`. After Zarinah is added,
Hearsay governance and the KERI event threshold remain separate policy layers:
generic KERI verification alone does not prove that both Hearsay controllers
approved an organization action. A controller using raw KERIOX APIs could
create a KERI-valid event alone; Hearsay rejects such an event unless its proof
contains both application approvals.

Hearsay has no hosted index or automatic global revocation discovery. A
verifier reports lifecycle status only from the revocation evidence explicitly
supplied to it. `knows` is an issuer's assertion, not proof that the assertion
is objectively true, proof of legal identity, or proof of unique humanity.

Proof bundles disclose their records and participating AIDs to recipients; the
MVP has no privacy layer. Pre-rotation is implemented, but encrypted backups,
secure custody, and disaster recovery are not production designs.
