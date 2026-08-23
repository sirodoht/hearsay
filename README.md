# Hearsay

Hearsay is a local Rust CLI prototype for stable KERI identities, explicit
organization governance, and personally-known attestations. It uses the
published KERIOX `0.17.13` libraries and builds its local witness/watcher image
from the matching `v0.17.13` release tag.

The current CLI can create, persist, reload, and independently verify
transferable individual identities. Every inception commits to an independent
next key and requires at least two receipts from the three configured local
witnesses.

## Local network

Start the KERIOX services and generate their AID-based configuration:

```bash
docker compose -f infrastructure/docker-compose.yml up -d --build --wait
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

Add `--json` to any command for one machine-readable JSON document. Generated
participant state under `.demo/` and the live network configuration are
ignored by Git.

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

The three witnesses are local containers, not independent operators. Their
receipt threshold improves protocol coverage but does not provide operational
independence. Additional governance, lifecycle, privacy, and recovery
limitations are documented as those features are implemented.
