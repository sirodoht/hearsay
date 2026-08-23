# Hearsay

Hearsay is a local Rust CLI prototype for stable KERI identities, explicit
organization governance, and personally-known attestations. Implementation is
following the approved MVP specification milestone by milestone.

## Milestone 1: pinned KERIOX infrastructure

The current implementation pins the published `keri-controller` and
`keri-core` crates to release `0.17.13`, builds witness/watcher infrastructure
from the matching `v0.17.13` tag, generates local network configuration from
live OOBIs, and includes an inception smoke test requiring two witness receipts.

```bash
cargo test
docker compose -f infrastructure/docker-compose.yml up -d --build --wait
./infrastructure/smoke-test.sh
```

See [infrastructure/README.md](infrastructure/README.md) for service details.

The full CLI and identity persistence safeguards arrive in subsequent
milestones; this initial milestone is deliberately limited to the dependency,
infrastructure, and acceptance spike.
