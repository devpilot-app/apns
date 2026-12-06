# relay deployment runbook (EC2 + Docker Compose)

Target topology: one Ubuntu 24.04 EC2 instance; Caddy terminates TLS and
reverse-proxies WSS to the relay; the relay and its bbolt data volume run in
Docker. A single instance is a deliberate choice — WSS is a stateful
connection, and scaling out requires a shared routing layer first.

## 1. Prerequisites

1. An EC2 instance (t4g.small to start), an allocated Elastic IP, and a domain
   A record pointing at that IP.
2. Security group allowing only `22/tcp` (restricted to your IP), `80/tcp`,
   `443/tcp`, `443/udp`, and `3478/udp` (self-hosted STUN responder for the
   P2P direct-connection feature; only bound when `STUN_PUBLIC_ADDR` is set).
3. Install Docker and the compose plugin, and verify clock sync:

   ```bash
   sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 chrony
   sudo systemctl enable --now chrony
   timedatectl status   # System clock synchronized: yes
   ```

   The JWT `iat` is clock-sensitive; too much skew gets a 403 from APNs.

## 2. Configuration

```bash
git clone https://github.com/devpilot-app/apns.git ~/apns
cd ~/apns/deploy
cp .env.example .env && chmod 600 .env
mkdir -p secrets && chmod 700 secrets
# Copy the downloaded AuthKey_XXXX.p8 to secrets/apns.p8
cp ~/Downloads/AuthKey_XXXX.p8 secrets/apns.p8 && chmod 600 secrets/apns.p8
$EDITOR .env   # fill in DOMAIN / APNS_KEY_ID / APNS_TEAM_ID / METRICS_TOKEN
               # TRUSTED_PROXY_COUNT=1 (required behind the Caddy reverse proxy,
               # so the real client IP is recovered from XFF)
```

On Linux, bind mounts preserve the host file's ownership, while the image runs
as distroless `nonroot` (uid/gid 65532). The `.p8` must be handed to that uid,
otherwise the key is unreadable inside the container and `/readyz` returns 503:

```bash
sudo chown 65532:65532 secrets/apns.p8
chmod 600 secrets/apns.p8
```

(The macOS + OrbStack mount layer remaps ownership, so this is usually
unnecessary there; on EC2 it is required.)

Both `.env` and `.p8` are excluded by `.gitignore` and `.dockerignore` and
never enter the image.

## 3. Start & self-check

```bash
docker compose pull && docker compose up -d
docker compose ps
curl -fsS https://relay.example.com/healthz   # ok
curl -fsS https://relay.example.com/readyz    # ready (includes APNs key availability)
curl -fsS https://relay.example.com/metrics | head
```

If `/readyz` returns 503, check `docker compose logs relay`: usual causes are
the `.p8` path, a Key ID / Team ID mismatch, or a wrong environment
(`production` / `sandbox`).

## 4. Pairing & integration testing

On the dev machine:

```bash
devpilot-hook install
devpilot-hook pair --relay https://relay.example.com
```

Enter the pairing code in the app's "Add Dev Machine". The app and the daemon
then connect to `/ws/app` and `/ws/daemon` respectively; you can watch
`devpilot_daemon_connections` and `devpilot_app_connections` on `/metrics`.

## 5. Upgrades

```bash
cd apns/deploy
docker compose pull && docker compose up -d
```

The bbolt schema is managed via `meta.schema_version`; there are no breaking
migrations at the moment. To roll back, point `image:` back at the previous tag.

### v0.3 approval-UX notes (staged category flip)

- v0.3 renames the approval notification category to `DEVPILOT_APPROVAL`
  (fixing the old `DEVPLOT_APPROVAL` typo). Shipping apps only register the
  old string, so keep `APNS_CATEGORY=DEVPLOT_APPROVAL` in `.env` until the
  app update with dual-category registration has rolled out, then drop the
  line to fall back to the new default.
- `QUOTA_EXEMPT_APPROVAL_PUSHES` defaulted to `1` in v0.3–v0.10; since
  v0.11 it defaults to `0` and is an emergency kill-switch only (see the
  v0.11 quota-policy section below).
- New REST endpoints: `POST /v1/decisions` (device credential; used by
  Live Activity buttons and as the notification-action fallback) and
  push-to-start reporting via `POST /v1/la-tokens {"event":"push_start"}`.

### v0.11 daily-quota policy (2026-12-04)

The free tier's 10-pushes/day quota now genuinely applies to approvals:

- **One delivery (event × device) = one unit.** A card start plus its
  fallback alert, or the cloud card plus the legacy session Live Activity,
  share a single unit — the old per-APNs-request metering could burn 2 units
  per approval or block the fallback after a 410.
- **Close/session-ended pushes are unconditionally exempt.** An exhausted
  quota can never leave a shown lock-screen card undismissed (invariant I4).
- `QUOTA_EXEMPT_APPROVAL_PUSHES` defaults to `0`. Set it to `1` to restore
  the v0.10 behavior (all approval-scope pushes exempt) in an emergency.
- **Exhausted notice (default on, `QUOTA_EXHAUSTED_NOTICE=0` to silence):**
  the first time a free daemon hits the wall on a UTC day, the device gets
  one action-less "Daily push limit reached" push (category
  `DEVPILOT_QUOTA`, collapse id `quota-<day>`); tapping it opens the app's
  paywall. Pro and self-hosted relays never send it.
- `GET /v1/pending` carries an additive `quota: {used, limit, reset_at}`
  snapshot when the daily gate is on (absent on self-hosted).

**Migration on existing deployments:** if `.env` still pins
`QUOTA_EXEMPT_APPROVAL_PUSHES=1`, remove the line (or set `0`) **in the same
`docker compose up -d` as the image bump to 0.11** — flipping the env before
the image would make the old binary count `session_ended` pushes, which the
new policy exempts.

### Pro tier receipt enforcement (official deployment only)

The daemon tier used to be a client-side claim: any free user pointing the
"self-hosted relay" field at the official domain (a trailing slash was enough
to defeat the string compare) paired at pro quota. The server now verifies an
Apple-signed StoreKit 2 transaction JWS (`pro_jws` field on `/v1/pair` and
`/v1/devices/token`) before granting pro.

- `ENFORCE_PRO_TIER=1` — turn on receipt verification. **Official deployment
  only.** Self-hosted deployments must NOT set it: without it the server
  behaves exactly like v1 (client claims pass through, app grants pro on
  self-hosted by design).
- `PRO_PRODUCT_IDS` — comma list, defaults to the monthly/annual/lifetime
  product IDs. Leave the default unless products change.
- `JWS_ALLOWED_ENVIRONMENTS` — defaults to `Production`. Staging may set
  `Production,Sandbox` (TestFlight purchases live in the Sandbox environment).
- `RESET_TIERS_ON_BOOT=1` — one-shot sweep: sets every daemon tier to free at
  startup. Run it once on the day you enable enforcement, then REMOVE the env
  and restart (otherwise every boot wipes tiers again).

**Rollout order** (free users must not lose the pair, pro users must recover
automatically):

1. Ship the app update that sends `pro_jws` first. Old servers ignore the
   unknown field; nothing changes.
2. Deploy this relay version with `ENFORCE_PRO_TIER` unset and observe.
3. Enable enforcement: set `ENFORCE_PRO_TIER=1` **and** `RESET_TIERS_ON_BOOT=1`,
   restart once (this clears legacy self-claimed pro tiers, including
   exploited ones).
4. Remove `RESET_TIERS_ON_BOOT`, restart. Legit pro users recover pro
   automatically on their next app cold start (24 h throttled tier re-sync)
   or the next entitlement flip.

> **Official deployment status**: steps 2–4 completed 2026-11-04 during the
> pre-launch beta window (zero members, sweep count = 0), with
> `JWS_ALLOWED_ENVIRONMENTS=Production,Sandbox` because TestFlight IAP lives
> in the Sandbox environment. **After public launch** tighten it back to
> `Production` — and never re-add `RESET_TIERS_ON_BOOT` once real members
> exist: it wipes every daemon tier on boot.

Verification failure semantics (2026-12-06): pairing never fails on tier — an
unverifiable pro claim silently pairs as free (response echoes the applied
`tier`). `/v1/devices/token` upgrading to pro without a valid receipt returns
**422 with a machine-readable `reason`** (`missing|malformed|chain|signature|
bundle|product|environment|revoked|expired`) and leaves the tier untouched —
but the APNs token and `apns_env` **are persisted first**, so a rejected-receipt
Pro user can still rotate tokens / reinstall without losing push entirely.
Clients treat 422 as settled for that JWS. `/banGuard` does not count 422
toward IP bans (expected business result).

Billing grace period (2026-12-06): the verifier accepts a receipt whose
`expiresDate` has passed while `gracePeriodExpiresDate` (Apple's billing-grace
window, JWS payload field) carries a future date — Apple keeps subscribers
entitled during grace, so rejecting them would downgrade paying users to the
10/day free quota. `outcome=verified,reason=grace` on
`devpilot_pro_receipt_total` marks these acceptances. The field is only
honored when it carries a future date (observed as `null` outside a grace
period on StoreKit Testing receipts), so a lapsed receipt gains no extra
validity from it. Note this only matters if Billing Grace Period is enabled
for the app in App Store Connect.

Purchases made while running from Xcode (StoreKit Testing) never verify here,
by design: those receipts carry a single self-signed certificate
(`CN=StoreKit Testing in Xcode`, `environment=Xcode`) and are rejected at the
`x5c` length check — they show up as `reason="malformed"`, **not**
`reason="environment"`. Use the app's `DevPilot-Sandbox` scheme with a Sandbox
Apple Account to test the real receipt path.

`GET /v1/pending` additionally returns `tier` ("free"|"pro") whenever the
quota engine is present (official deployment), independent of the daily gate
— the app uses it to detect a "locally Pro × relay free" desync and surface a
repair banner instead of failing silently (the 2026-12-05 incident: an
Xcode-StoreKit-Testing purchase kept a real user on free quota with zero UI
signal).

Alert condition to watch: `devpilot_pro_receipt_total{outcome="rejected",
reason="environment"}` climbing means the environment allowlist is rejecting
real purchases (e.g. `JWS_ALLOWED_ENVIRONMENTS` tightened while TestFlight
IAP still lives in Sandbox).

Not in scope (documented hardening backlog): OCSP revocation checks for the
Apple signing chain, and a per-`transactionId` binding ledger (one receipt
serving many daemons) — replay is family-sharing-scale abuse, orders of
magnitude smaller than the hole this closes.

## 6. Backups

Online backups go through the in-process snapshot endpoint (bbolt `View →
WriteTo` inside the running relay — consistent, no lock conflicts, writes
via tmp-file + atomic rename). It reuses `METRICS_TOKEN` and is disabled
unless that token is set:

```bash
curl -fsS -X POST \
  -H "Authorization: Bearer $METRICS_TOKEN" \
  https://relay.example.com/admin/snapshot
# {"path":"/data/snapshots/relay-20261104T030000Z.db","bytes":98304,"duration_ms":4}
```

Daily schedule on the host (keeps the last 7 days; the snapshot lands in the
named volume `deploy_relay-data` — volume names carry the compose project
prefix, confirm with `docker volume ls` — so also sync it offsite). The
official deployment uses the systemd timer in `deploy/systemd/` (Ubuntu
24.04 has no crontab; `Persistent=true` catches missed runs). Install:

```bash
sudo install -D -m 755 deploy/systemd/relay-snapshot.sh /home/ubuntu/bin/relay-snapshot.sh
sudo install -m 644 deploy/systemd/relay-snapshot.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now relay-snapshot.timer
```

Equivalent cron template:

```cron
0 3 * * * cd /home/ubuntu/apns/deploy && set -a && . ./.env && set +a && curl -fsS -m 60 -X POST -H "Authorization: Bearer $METRICS_TOKEN" https://YOUR_DOMAIN/admin/snapshot >> snapshot-cron.log 2>&1
30 3 * * * docker run --rm -v deploy_relay-data:/data alpine:3.20 sh -c 'cd /data/snapshots && ls -1t | tail -n +8 | xargs -r rm --' >> snapshot-cron.log 2>&1
```

The `devpilot-relay snapshot` subcommand still exists but only works while
the relay is **stopped** (bbolt takes an exclusive flock; a second process
open against a running relay times out — it prints a hint pointing here).
Use it for restore-path drills: stop the relay, snapshot/verify/replace
`/data/relay.db`, start it again.

## 7. Monitoring & alerting

At minimum, watch:

- `/readyz` returning non-200;
- `devpilot_apns_pushes_total{status="410"}` (token invalidated; clients re-register);
- `devpilot_apns_pushes_total{status="429"}` (rate limited);
- `devpilot_apns_pushes_total{status="403"}` (key/clock problem — must alert);
- `devpilot_pending_approvals` staying high (user phones not receiving notifications).

Logs are structured JSON (docker json-file driver, rotation capped).

## 8. `.p8` and app-side checklist (run once credentials are available)

1. Apple Developer → Certificates, Identifiers & Profiles → Keys → `+` →
   Apple Push Notifications service (APNs); download the `.p8`
   (**downloadable only once**).
2. Note the Key ID; the Team ID is on the Membership page (`D8N2Q2WZ86` for
   this project).
3. Enable Push Notifications and Time Sensitive Notifications on App ID
   `com.twotwoba.devpilot`, then regenerate the provisioning profile.
4. Add the `aps-environment` and
   `com.apple.developer.usernotifications.time-sensitive` entitlements to the
   iOS project.
5. Validate first with `APNS_ENVIRONMENT=sandbox` + a development device
   token, then switch to `production`.
6. The Live Activity topic must be
   `com.twotwoba.devpilot.push-type.liveactivity`.

## 9. Troubleshooting

| Symptom | Diagnosis |
|---|---|
| All client transports are plain HTTPS long-poll — no proxy buffering flags are required.
| `/readyz` 503 | `.p8` unreadable / wrong Key ID / wrong Team ID |
| APNs 403 `ExpiredProviderToken` | Server clock drift; check chrony |
| APNs 403 `BadCertificateEnvironment` | sandbox token sent to production |
| Pairing code invalid | Expired after 15 minutes or already used; run `pair` again |
| Direct connection fails on every network | `STUN_PUBLIC_ADDR` set but `3478/udp` not reachable (security group / firewall); check `docker logs devpilot-relay` for the STUN responder line |
| 417/429 | Same topic sent too fast; the relay backs off built-in — if persistent, scale up or throttle |
