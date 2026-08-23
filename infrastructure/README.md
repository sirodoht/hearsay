# Local KERIOX infrastructure

Milestone 1 runs three upstream KERIOX witnesses and one watcher. The image is
built from the KERIOX `v0.17.13` release tag. The Docker build also verifies
that the annotated tag peels to source commit
`b25ba2b1b276706cbe103bc185224071a5e73579` and fails on a mismatch.

The release tag's committed workspace lockfile is stale relative to its
manifests. `keriox-v0.17.13.Cargo.lock` is a resolved replacement generated
from that exact release tree on August 22, 2026. The build copies it into the
tree and continues to enforce Cargo's `--locked` mode.

Start the services and run the acceptance smoke test:

```bash
docker compose -f infrastructure/docker-compose.yml up -d --build --wait
./infrastructure/smoke-test.sh
```

The services bind only to local development ports:

| Service | Host port | Readiness endpoint |
|---|---:|---|
| witness-1 | 3232 | `/info` |
| witness-2 | 3233 | `/info` |
| witness-3 | 3234 | `/info` |
| watcher | 3235 | `/info` |

`generate-config.sh` discovers the deterministic infrastructure AIDs through
their OOBI introduction endpoints and writes `config/local-network.json`.
That generated file is intentionally ignored by Git.

Stop and remove the local infrastructure, including its named development
volumes, with:

```bash
docker compose -f infrastructure/docker-compose.yml down --volumes
```
