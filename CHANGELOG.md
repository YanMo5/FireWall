# Changelog

All notable changes to CrossGuard are recorded here. The project uses a
single-node management plane with a local nftables agent; Windows WFP support
is tracked separately in `docs/windows-dataplane.md`.

## [Unreleased]

### Security

- Management loopback listener now runs TLS 1.3 with a local CA; plaintext
  HTTP on 8443 returns 400. The safe-apply probe uses HTTPS.
- SSH is key-only by default in the reference deployment: password
  authentication and direct root login are disabled, MaxAuthTries is 3.
- Boot restore is fail-closed: missing or invalid applied rulesets load an
  SSH-and-loopback-only emergency table instead of leaving the host unfiltered.
- Policy updates normalize document metadata version to the policy version, so
  nft log prefixes and `/logs` no longer report a stale version.

### Added

- `crossguard-restore.service` and restore script with checksum verification,
  `nft --check`, staged `.next` recovery, and a `.confirmed` marker.
- journald data-plane log consumer with agent-ID binding, automatic reconnect,
  bounded batching, 10k-row cap, and `crossguard_logs_dropped_total`.
- `crossguard-maintenance-*` systemd timers for a server-local kernel reboot
  maintenance window and post-reboot evidence collection.
- Minimal mTLS gRPC agent-outbound transport (HTTP/2 Pull/Push) for the
  single-node loop; client certificate CN is bound to the claimed agent ID.
- `-agent-rpc-loopback`, `-applied-ruleset`, `-journalctl-path` serve flags.
- Deployment tutorial: `docs/部署教程.md`.

### Changed

- nft rule logging is split into a rate-limited log rule and a separate verdict
  rule; the log prefix carries action=accept/drop.
- FileStore coalesces data-plane log snapshots instead of rewriting the whole
  store on every 500ms batch.
- Heartbeat uses a single locked TouchAgent mutation; it cannot overwrite
  appliedVersion/ruleset metadata written by an apply.
- Frontend nginx uses Docker DNS resolver + variable backend proxy, avoiding
  stale backend IPs after compose recreate.
- v5 policy removes 8080/5432 host publishes and input allowances; only 80,
  SSH 22, and loopback console 8443 remain.

### Fixed

- `FuzzFixtureLoad` found whitespace-only case IDs accepted by the fixture
  loader; IDs are now trimmed before validation.
- Old RPC HTTP/Proxy path removed; only the outbound Pull/Push transport and
  its command executor remain.

### Known limitations

- MFA is still an interface only (no TOTP/WebAuthn enrollment yet).
- The management service still runs as root for systemd-run rollback timers;
  a privileged Unix-socket helper is the planned replacement.
- SSH source CIDR restriction is pending a fixed admin network.
- Multi-node signed SafetyTickets and a standalone remote agent are not done.
- Real reboot/FI-08 evidence is pending the server-local maintenance timer.

## [0.1.0] - 2026-11-19

- Initial single-node management plane, Linux nftables agent, policy gates,
  audit hash chain, RBAC, hardening profile, and Windows WFP skeleton.
