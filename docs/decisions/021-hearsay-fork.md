# 021: Hearsay is an independent fork

- Date: 2026-08-29
- Status: accepted
- Source: product owner
- Fork base: `621171f60f828ee0d37d18253c84e8d612d2bc36`

Hearsay is an independent fork of Mabel.

* https://github.com/sirodoht/hearsay
* https://github.com/geoah/mabel

Both projects continue to work and evolve in parallel. Hearsay is not a migration,
successor protocol or compatibility release.

Every operational namespace belongs to Hearsay alone: Rust crates, executable,
environment variables, home directory, links, DNS records, protobuf package,
cryptographic domains, network ALPN, native application identifier, containers,
volumes, artifacts and release destinations. Hearsay reads no Mabel data and
offers no Mabel aliases or fallback behavior.

The projects must install and run side by side. Hearsay therefore uses its own
application data and container topology, HTTP ports `9180..=9187`, and Iroh UDP
ports `9170..=9177`. It never moves, attaches or deletes the other project's
homes, application containers or Docker volumes.

Current documentation describes Hearsay; references to Mabel are valid only in
the Mabel repository: https://github.com/geoah/mabel
