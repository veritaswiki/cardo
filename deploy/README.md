# Cardo Deployment Templates (`deploy/`)

> These files are **sanitized reference templates** using RFC 2606 domains (`cardo.example`) and RFC 6598 Tailnet/loopback addresses (`100.64.x.x` / `127.0.0.1`). Do not commit real credentials, emails, tokens, or host-specific IPs.

## 1. Secure Directory & File Permissions (`0700` / `0600`)

Before starting `cardo` or `cardo-probe`, lock down configuration, secrets, and state directories:

```bash
sudo install -d -m 0700 -o cardo -g cardo /etc/cardo /var/lib/cardo /run/secrets/cardo
sudo install -m 0600 -o cardo -g cardo cardo.example.yaml /etc/cardo/cardo.yaml

# Generate a 32-byte random HMAC-SHA256 shared secret for edge probes
umask 077
openssl rand -hex 32 | sudo tee /etc/cardo/probe-hmac.key > /dev/null
sudo chown cardo:cardo /etc/cardo/probe-hmac.key
sudo chmod 0600 /etc/cardo/probe-hmac.key
```

Key invariants enforced at runtime by `cardo`:
- Data directory (`/var/lib/cardo`) is forced to `0700`.
- SQLite database (`cardo.db`, WAL/SHM), `backups/*.yaml` config snapshots, and OAuth state files are written with `0600`.
- `server.bind_host` rejects wildcard (`0.0.0.0`, `::`) and public routable IPs; bind strictly to `127.0.0.1` or an explicit Tailnet `100.64.x.x` address.
- All configuration credentials MUST use `env:<VAR>` or `file:<PATH>` references (`#json:<key>` / `#env:<KEY>` supported); plaintext secrets fail `cardo validate`.

## 2. Pre-Flight Validation

Always validate configuration offline before starting or reloading:

```bash
cardo validate --config /etc/cardo/cardo.yaml
cardo --config /etc/cardo/cardo.yaml --snapshot-once
```

## 3. Safe Side-by-Side Coexistence (Dual-Track Migration)

When staging Cardo alongside existing local services:
1. Choose a non-conflicting loopback port in `server.port` (e.g. `127.0.0.1:18090`) while legacy services continue serving their existing ports untouched.
2. Verify `/healthz`, `/api/hub`, `/api/network`, `/api/ai-connect`, `/api/logs`, and virtual MCP routes locally before updating reverse-proxy or Cloudflare Tunnel ingress routes.
3. Keep `ingress.dual_track_domains` configured during cutover so existing clients migrate smoothly without downtime.
4. Never modify or restart external model proxy plugins when running Cardo in front of upstream gateways.

## 4. Edge Probe (`cardo-probe`)

`cardo-probe` runs a single-threaded Tokio runtime (`< 8 MiB` RSS) and pushes only unidirectional HMAC-SHA256 anti-replay signed heartbeats and pre-redacted allowlisted logs:
- Supports outbound `socks5h://` proxies via `--proxy-url socks5h://127.0.0.1:7891`.
- Uses capped exponential backoff on hub errors to prevent reconnect storms.
- `deploy/cardo-probe.service` includes `SupplementaryGroups=systemd-journal` so the unprivileged `cardo-probe` user can read allowlisted `--systemd-unit` logs via `journalctl`.
- Test connectivity with `--once`:

```bash
cardo-probe \
  --hub-url http://100.64.0.10:18080 \
  --node-id edge-relay-01 \
  --role relay \
  --hmac-secret-file /etc/cardo/probe-hmac.key \
  --log-file sing-box:/var/log/sing-box.log \
  --once
```

## 5. Signed Incremental Updates & Rollback

1. Pack a signed release with `qbsdiff` (`bsdiff40`) deltas and Ed25519 signatures:
   ```bash
   cardo pack-release \
     --old ./prev/cardo \
     --new ./target/release/cardo \
     --out ./dist-release \
     --version 0.2.0 \
     --signing-key-file /run/secrets/cardo-release.ed25519
   ```
2. Configure `update.publisher_pubkey_hex` in `/etc/cardo/cardo.yaml`.
3. Enable `cardo-update.timer` to run `cardo self-update --apply --config /etc/cardo/cardo.yaml`:
   - When `--config` is passed, `cardo self-update` automatically queries the running local daemon's `/healthz` endpoint (`http://{bind_host}:{port}/healthz`) to inspect live `active_streams` and `idle_gate_ready`, deferring automatically if any stream is active or the daemon is not idle-ready (bypassable manually via `--force-idle`).
   - Staged binaries are cryptographically verified (`SHA-256` + `Ed25519`) and must pass `--version` execution before atomically replacing the binary and preserving `.bak`.
4. After restarting `cardo.service`, verify `GET http://127.0.0.1:18080/healthz` reports `"status": "ok"` and `"modules_healthy": true`. If the post-restart health check fails, roll back instantaneously to the preserved `.bak` binary and restart:
   ```bash
   cardo self-update --rollback --config /etc/cardo/cardo.yaml
   sudo systemctl restart cardo.service
   cardo-probe self-update --rollback
   ```
