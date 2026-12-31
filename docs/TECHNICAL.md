# Homeostat — technical documentation

🇫🇷 [En français](TECHNIQUE.md)

> The project's single reference: architecture, protocol, security, data, deployment,
> operations and roadmap. Kept up to date with every change.

---

## Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Architecture](#2-architecture)
3. [Repository layout](#3-repository-layout)
4. [Ports and network flows](#4-ports-and-network-flows)
5. [Security: PKI, enrolment, mTLS](#5-security-pki-enrolment-mtls)
6. [Agent ↔ server protocol (7171)](#6-agent--server-protocol-7171)
7. [Agents: Debian and Windows](#7-agents-debian-and-windows)
8. [Update policies and scheduling](#8-update-policies-and-scheduling)
9. [Jobs: life cycle](#9-jobs-life-cycle)
10. [Web interface and REST API (7272)](#10-web-interface-and-rest-api-7272)
11. [Authentication: local, LDAP/AD, OIDC](#11-authentication-local-ldapad-oidc)
12. [Logging and audit](#12-logging-and-audit)
13. [Data model (SQLite)](#13-data-model-sqlite)
14. [Server configuration](#14-server-configuration)
15. [Deployment: native Debian package](#15-deployment-native-debian-package)
16. [Deployment: Docker](#16-deployment-docker)
17. [Installing agents](#17-installing-agents)
18. [Build, CI and releases](#18-build-ci-and-releases)
19. [Operations: backup, updating, troubleshooting](#19-operations-backup-updating-troubleshooting)
20. [Known limits and roadmap](#20-known-limits-and-roadmap)

---

## 1. Purpose and scope

Homeostat centralises the **software inventory** and **update installation** of a fleet of
**Debian 13** (amd64 and arm64, including Raspberry Pi) and **Windows** (10/11/Server 2016+) machines.

| Function | Details |
|---|---|
| Inventory | dpkg packages (Debian), applications from the *Uninstall* registry (Windows), OS, kernel, processor, memory, IP, reboot required |
| Update detection | `apt` (Debian, security told apart), Windows Update (WUA API, KB, MSRC severity), `winget` (third-party Windows applications) |
| Installation | Automatic (check every 5 min, 30 min, 1 h or 1 day, installed at once), scheduled (days + time + time zone) or manual, per **host** or **host group** |
| Targeting | *All* / *security only* scope, filter by source, exclusions with wildcards, manual selection of updates |
| Containers | **Docker Compose** projects, on hosts where the option is ticked: new images, update, back to the previous image if the new one does not start |
| Bans | Banned categories inherited global > group > host (beta, Windows previews, drivers, major versions, kernel, backports) + ban of a single update per host, reversible |
| Reboot | Never / if required / always, after a patch |
| Interface | Dashboard, Hosts (adding Debian/Windows, installed applications, updates, history), Groups, Software (fleet-wide inventory), Tasks, Scheduling, Alerts, Logs, Users, Integrations, Settings |
| Security | agent ↔ server mTLS with an internal CA, single-use enrolment tokens, pinned fingerprint, roles and user groups with rights per section, two-factor authentication (TOTP), CSRF, audit |
| Backup | Encrypted daily file (database, PKI, configuration), restore from the interface or the command line |
| UI authentication | Local accounts (argon2), LDAP / Active Directory, OIDC (Authentik, Keycloak, Entra ID…) |
| Deployment | Docker image **or** native `.deb` package that creates the service automatically |
| Logs | stdout + files rotated daily (server and agents), audit in the database, full output of every job |
| Notifications | E-mail (SMTP), Discord, Telegram, ntfy, Gotify and JSON webhook (Slack, Mattermost, Teams Workflows, n8n…), with a choice of events for each |
| Monitoring | **Zabbix** 7.0 LTS and 8.0 templates, in three languages, for a native or containerised server; **Homepage** widget |
| Integrations | **GitHub**: versions published but not yet in apt, reported without installing anything. **Portainer**: updates the stacks it deployed from Git |

**What Homeostat is not**: a package mirror (agents download from their usual sources: Debian
repositories, Windows Update/WSUS, winget), nor a tool for deploying new software.

---

## 2. Architecture

```
                         ┌───────────────────────────── Homeostat server (Rust, single binary) ───────────────────────────────┐
  Browser ─────HTTPS────▶│ :7272  UI (embedded SPA) + REST API /api/*  ── auth (session cookie + CSRF), RBAC                     │
  (admin/operator)       │                                                                                                       │
                         │ Scheduler (30 s) ── policies global > group > host ──▶ job creation                                   │
                         │                                                                                                       │
                         │ SQLite (WAL)  ── hosts, packages, updates, jobs, policies, users, sessions, audit                     │
                         │                                                                                                       │
  Agents ─────mTLS──────▶│ :7171  Agent API /api/v1/*  (long-poll, inventory, results)  + /install.sh /install.ps1 /downloads    │
                         │        Internal CA (rcgen): signs the agents' CSRs                                                    │
                         └───────────────────────────────────────────────────────────────────────────────────────────────────────┘
        ▲                                   ▲
        │ long-poll GET /api/v1/poll        │ POST /api/v1/inventory, /jobs/{id}/start|result
 ┌──────┴───────────────┐          ┌────────┴──────────────┐
 │ Debian agent (root)  │          │ Windows agent (SYSTEM)│
 │ systemd              │          │ Windows service       │
 │ apt / dpkg           │          │ WUA (COM via PS) +    │
 │                      │          │ winget + registry     │
 └──────────────────────┘          └───────────────────────┘
```

### "Pull" or "push"?

Both, without opening any port on the managed machines:

* **Logical push**: the agent keeps a **long-poll** request (`GET /api/v1/poll?wait=50`) open to the
  server at all times. As soon as a job is created (click in the UI, scheduled slot, automatic mode),
  the server wakes the waiting request (`tokio::sync::Notify`): the job leaves **immediately**
  (latency < 1 s), even behind NAT or an outbound firewall.
* **Pull**: the agent **scans periodically** (interval set by the policy, 60 min by default) and
  reports the inventory + available updates. This scan is what brings new updates into the console
  and triggers **automatic** mode.

Agents do not listen on any port: only the server exposes 7171 and 7272.

### Technical choices

| Component | Choice | Reason |
|---|---|---|
| Language | **Rust** (2021 edition) | Static binaries without a runtime, memory safety, same code for Debian and Windows |
| HTTP | axum 0.8 + hyper 1 + custom accept loop | Access to the TLS client certificate per connection (agent identification) |
| TLS | rustls 0.23 + **ring** provider | No OpenSSL, no cmake, trivial Windows cross-compilation |
| PKI | rcgen 0.13 | CA, server certificates, signing of agent CSRs |
| Database | SQLite (sqlx, WAL, embedded migrations) | No external dependency; enough for several thousand hosts |
| UI | Vanilla HTML/CSS/JS, embedded in the binary (rust-embed) | No Node build chain, strict CSP (`script-src 'self'`) |
| Windows Update | WUA API (COM) through embedded PowerShell scripts | Official, robust API, independent of the language (category GUIDs) |
| Windows service | `windows-service` crate | Native service with automatic restart on failure |

---

## 3. Repository layout

```
homeostat/
├── Cargo.toml                    # workspace + release profile (LTO, strip)
├── crates/
│   ├── common/                   # shared protocol types (serde)
│   ├── server/
│   │   ├── migrations/           # SQLite schema (sqlx migrate, embedded)
│   │   ├── ui/                   # SPA: index.html, app.js, theme.js, style.css, icons.svg, fonts/
│   │   └── src/
│   │       ├── main.rs           # CLI (run, info, backup, restore, reset-password, reset-mfa, sample-config, healthcheck)
│   │       ├── config.rs         # TOML config + environment overrides
│   │       ├── pki.rs            # CA, 7171 / 7272 certificates, CSR signing
│   │       ├── access.rs         # sections, rights per user group
│   │       ├── addresses.rs      # fallback addresses given to agents
│   │       ├── vault.rs          # encryption of the secrets kept in the database
│   │       ├── backup/           # encrypted backup (.hbk), rotation, restore
│   │       ├── tlsserve.rs       # HTTP(S) accept loop, client certificate injection
│   │       ├── agent_api.rs      # 7171 API (enrolment, long-poll, inventory, results)
│   │       ├── scripts.rs        # install.sh / install.ps1 / downloads / installation commands
│   │       ├── policy.rs         # policies, inheritance, slot computation, job creation
│   │       ├── i18n.rs           # languages: translation of responses, notifications and scripts
│   │       ├── live.rs           # log of running patches (memory, written to the database every tick)
│   │       ├── alerts.rs         # alerts derived from the state of the hosts
│   │       ├── scheduler.rs      # 30 s loop: automatic, scheduled, expiry, purge
│   │       ├── containers.rs     # containers: inventory, eligibility, job creation
│   │       ├── notify.rs         # events, webhook from server.toml
│   │       ├── contacts.rs       # notifications: e-mail, Discord, Telegram, ntfy, Gotify, webhook
│   │       ├── monitoring.rs     # /api/monitoring, /api/homepage and Zabbix templates
│   │       ├── maintenance.rs    # maintenance mode of a host
│   │       ├── weekly.rs         # weekly summary
│   │       ├── hooks.rs          # scripts of a patch, services to check
│   │       ├── smart.rs          # disk health: verdict, notification
│   │       ├── support.rs        # end of support of the systems
│   │       ├── cve.rs            # vulnerabilities fixed by each update
│   │       ├── integrations/     # services queried by the server: github.rs, portainer/
│   │       ├── logging.rs        # tracing to stdout + rotated files
│   │       └── web/              # UI REST API: auth.rs (local/LDAP/OIDC), mfa.rs, api.rs, console.rs, users.rs
│   └── agent/
│       └── src/
│           ├── main.rs           # CLI (run, enroll, inventory, status, check, service …)
│           ├── runner.rs         # long-poll, periodic scans, sequential job execution
│           ├── live.rs           # step, progress and log sent during a patch
│           ├── client.rs         # mTLS HTTP client + enrolment
│           ├── servers.rs        # server addresses: main, fallback, return
│           ├── tls.rs            # verifier with a pinned CA
│           ├── linux.rs          # dpkg/apt
│           ├── docker.rs         # Docker Compose containers
│           ├── repos.rs          # apt repositories and their state
│           ├── hooks.rs          # scripts before and after a patch, service checks
│           ├── smart.rs          # condition of the physical disks
│           ├── windows.rs        # WUA + winget + registry
│           ├── winget_parse.rs   # winget output parser (localised headers)
│           ├── service.rs        # Windows service
│           ├── update.rs         # the agent updating itself, back to the old one
│           └── scripts/          # wu_scan.ps1, wu_install.ps1, physical_disks.ps1 (embedded)
├── packaging/
│   ├── server.toml.example       # commented configuration (installed as /etc/homeostat/server.toml)
│   ├── debian/                   # systemd units + maintainer scripts (postinst…)
│   ├── scripts/                  # install-agent.sh / install-agent.ps1 (served by the server)
│   ├── i18n/                     # translation checks (CI)
│   ├── tests/                    # real tests of the agent on Windows and Linux (CI)
│   ├── zabbix/                   # 7.0 and 8.0 templates in fr/en/es, produced by generate.py
│   ├── build-agents.sh           # agents for every architecture (also for the Dockerfile)
│   └── build-release.sh          # builds dist/ (debs + agents)
├── Dockerfile, docker-compose.yml
├── rust-toolchain.toml          # pinned Rust version
├── README.md                     # installation (English then French)
├── CHANGELOG.md, CHANGELOG.fr.md # release notes, used in the Releases
├── .github/workflows/            # ci.yml (tests, clippy, Windows cross), docker.yml (image, not published), release.yml (debs, GitHub Release)
└── docs/                         # TECHNICAL.md (this document), TECHNIQUE.md (in French)
```

---

## 4. Ports and network flows

| Port | Direction | Protocol | Use |
|---|---|---|---|
| **7272/tcp** | browser → server | HTTPS (self-signed by default) or HTTP behind a reverse proxy | Web interface + REST API + `/install.*` + `/downloads/*` when they are needed (§ 5.2) |
| **7171/tcp** | agent → server | HTTPS **mTLS** (internal CA) | Enrolment, long-poll, inventory, results + installation scripts/binaries |
| agent outbound | agent → Internet/WSUS | depends on the OS | Debian repositories, Windows Update / WSUS, winget sources, Docker image registries |
| server outbound (optional) | server → IdP / directory / messaging services | HTTPS / LDAP(S) / SMTP | OIDC, LDAP, notifications |
| server outbound (optional) | server → `api.github.com` | HTTPS | GitHub integration, one request per project per day, and one for Homeostat |
| server outbound (optional) | server → Portainer | HTTPS (9443 by default) | Portainer integration: reading every 5 min, redeployments |
| monitoring (optional) | Zabbix, Homepage → server | HTTPS on 7272 | `GET /api/monitoring`, `GET /api/homepage` |

Minimal firewall rules: allow **7171** from the agents' networks, **7272** from the administration
workstations. No inbound port on the agents.

---

## 5. Security: PKI, enrolment, mTLS

### 5.1 Internal PKI (generated at first start, `<data_dir>/pki/`)

| File | Role |
|---|---|
| `ca.crt` / `ca.key` (0600) | "Homeostat Internal CA", ECDSA P-256, 20 years, `pathLen=0` |
| `server.crt` / `server.key` | Port 7171 certificate signed by the CA, EKU `serverAuth`, SAN = `public_host` + `extra_sans` + hostname + `localhost`/`127.0.0.1`. **Reissued automatically** if the list of SANs changes, **keeping the key** (script pinning stays valid). |
| `web.crt` / `web.key` | Self-signed certificate of the 7272 UI (`tls = "self-signed"` mode) |
| `server.sans` | List of the SANs of the current 7171 certificate |
| `secrets.key` (0600) | Key of the secrets encrypted in the database (two-factor authentication, backup password). If it is lost, they are unreadable: `reset-mfa`, then a new backup password |

The **CA fingerprint** (`sha256:<hex>`) is shown in *Settings* and in every installation
command; `homeostat-server info` also prints it on the command line.

### 5.2 Enrolling an agent

1. An operator creates the host in the UI (**Hosts → Add a host**, name + **Debian/Windows** + group).
   The server generates a **192-bit random token**, stores only its **SHA-256**, valid for
   `enroll_token_hours` (24 h by default), **single use**.
2. The UI shows a command ready to copy:
   * **Debian**: `curl -k --pinnedpubkey 'sha256//<7171 public key>' https://srv:7171/install.sh | $([ $(id -u) = 0 ] || echo sudo) bash -s -- …` (`sudo` only when not root)
     → `curl` refuses the connection if the server's public key does not match (anti-MITM without a
     public CA).
   * **Windows**: PowerShell (admin) that sets a `ServerCertificateValidationCallback` comparing the
     **SHA-256 of the 7171 certificate** before downloading `install.ps1` and the agent.
3. The agent:
   1. fetches `GET /api/v1/ca`, computes its fingerprint and **compares it with `--ca-fingerprint`**
      (failure = immediate stop, "possible interception");
   2. generates its ECDSA P-256 key pair **locally** (the private key never leaves the host);
   3. sends a **CSR** + the token + its OS to `POST /api/v1/enroll` over TLS verified against the pinned CA;
4. The server checks the token (hash, expiry) and that **the OS declared in the UI matches**,
   signs the CSR (CN = **host UUID**, EKU `clientAuth`, validity `cert_days`), records the
   **certificate fingerprint** and invalidates the token **atomically** (`UPDATE … WHERE
   enroll_token_hash = ?`: two simultaneous enrolments with the same token cannot both succeed).
   A first **scan** is queued.
5. The agent checks that the CA returned is **identical to the pinned CA**, then writes key,
   certificate, CA and config **directly as 0600** (temporary file + atomic rename).

Protection of enrolment (unauthenticated route):

* body limited to **64 KiB** (the rest of the agent API: 64 MiB, after mTLS authentication);
* **10 invalid tokens / 15 min per IP** → `429` lockout for `lockout_minutes` (audit `enroll.locked`);
* the token is passed to the agent in the **`HOMEOSTAT_ENROLL_TOKEN`** variable (installation scripts),
  so it does not appear in the agent's process list.

Installation files (`/install.*`, `/downloads/*`, `/api/v1/downloads`, ports 7171 and 7272):
**404** except when they are needed (`scripts::when_needed`).

* Open to all if a host has a valid, unused token, then for 30 min after its enrolment, to finish or
  run the installation again.
* `/downloads/*` always open to an enrolled agent, through its certificate (agent update, § 7.5).
* Always open to a signed-in administrator.

### 5.2 bis Renewal of agent certificates

* Default validity **365 days** (`agents.cert_days`, warning at startup above 825).
* In the **last third** of the validity period, the long-poll response carries `settings.renew_cert = true`.
  The agent generates a **new key** locally and calls `POST /api/v1/renew` (authenticated with its
  current certificate).
* The server records the new certificate and keeps the old one in `cert_fingerprint_prev`:
  both are accepted **until the first request with the new one**, which revokes the old one.
  If the response is lost, the agent carries on with the old one and the server asks for renewal again.
* On the agent side, the new pair is written as `agent.key.new` then `agent.crt.new` (marker of a
  complete pair) before being renamed; a stop at any moment is recovered at startup.
  The mTLS client is replaced on the fly, without restarting the service.

### 5.3 Authentication of agent requests

* Port 7171 asks for a client certificate (`WebPkiClientVerifier` with `allow_unauthenticated` so
  that `/enroll`, `/ca` and `/install.*` answer before enrolment).
* Every agent API request requires a client certificate whose **SHA-256 fingerprint** matches an
  `active` host in the database (current certificate, or the previous one during a renewal).
  A job can only be started/closed by **its own** host, and a result is only accepted for a job that
  is still `sent`/`running` (otherwise `409`, which the agent does not retry). **Deleting a host therefore revokes its agent instantly** (403),
  without a CRL. Re-enrolling (`Re-enrol` in the UI + `--force`) replaces the fingerprint.
* On the agent side, the verifier validates the chain to the **pinned CA only** (not the system CAs).
  By default (`relaxed_hostname_check = true`) a name missing from the SANs is tolerated, while the
  chain and the `serverAuth` EKU are still checked (an agent certificate, `clientAuth`, cannot
  impersonate the server). Set it to `false` to require a strict name match. The fallback IP is in the
  certificate, but it is read when the server starts: with `false`, give the server a fixed IP, or
  restart it after an IP change.

### 5.3 bis Server addresses: name, then IP

The agent knows a **main address** (`public_host`) and **fallback addresses**. By default, the fallback is
the server's detected IP; in a container it cannot be detected and the list is empty. It is set in
**Settings → Agent channel**; if empty, only the main address is used.

* Unreachable address (DNS, network, TLS): the agent tries the next one **right away**. An HTTP error
  response from the server does not change the address.
* Every 10 min, it tries the main address again in the background and goes back to it as soon as it answers.
* The server sends the list at every contact; the agent keeps it on disk. The address used for its
  enrolment always remains as a last resort. The host's page, *Network* tab, shows the one in use.
* After a long outage, the agent spaces its attempts up to 2 min apart: a host may take that long to come back.
* When adding a host, the installation command is offered with the name or with the IP.

**The IP is as safe as the name**: on 7171, the agent trusts neither DNS nor a public authority, it only
accepts a certificate signed by the internal CA it has pinned. The web interface certificate (7272),
self-signed or public, plays no part. Requires an agent ≥ 0.3.4; an older one keeps its single address.

### 5.4 Web interface

* Local passwords: **argon2id** (random salt). Policy: **≥ 12 characters**, does not contain the
  username, ≥ 5 distinct characters, list of common passwords refused.
  Changing your password **signs out your other sessions**; for `admin`, it deletes the
  `initial-admin-password` file.
* Session: 256-bit random token in the `__Host-homeostat_session` cookie (`HttpOnly`, `Secure`,
  `SameSite=Lax`, `Path=/`, `__Host-` prefix = cannot be set by a subdomain); only its SHA-256 is
  stored. Maximum duration `session_hours`, **sign-out after `session_idle_minutes` of inactivity**
  (60 min). Automatic UI refreshes without any user action for 1 min carry
  `X-Homeostat-Background: 1` and do not extend the session.
* **CSRF**: session token returned at sign-in, required in `X-CSRF-Token` for every non-GET request
  (constant-time comparison).
* **Brute-force protection** (in memory, 15 min window, `lockout_minutes` lockout, `429` response):
  `login_max_failures` (5) failures per **account + IP**, ×4 per **IP**, ×10 per **account** across all
  IPs (distributed attack). Audit `login.failed` / `login.locked`.
* **No account enumeration**: a dummy Argon2 is computed for an unknown account, same message and
  comparable duration; random 300–700 ms delay on failure.
* **Reverse proxy**: `X-Forwarded-For/-Proto/-Host` are read **only** if the connection comes from an
  address in `web.trusted_proxies` (IP or CIDR). Otherwise the recorded IP is that of the connection
  (a client can neither forge its IP in the audit nor get around the lockout).
* Headers: strict CSP (`script-src 'self'`, `object-src 'none'`, `base-uri 'none'`,
  `form-action 'self'`, `frame-ancestors 'none'`), **HSTS** (if TLS), `Permissions-Policy`,
  `Cross-Origin-Opener-Policy` / `-Resource-Policy: same-origin`, `X-Frame-Options: DENY`,
  `nosniff`, `Referrer-Policy: same-origin`, **`Cache-Control: no-store`** on the whole API.
  All dynamic values in the UI are escaped. API request bodies limited to 1 MiB.

### 5.4 bis Network layer (7171 and 7272)

* TLS handshake: 15 s max; **HTTP headers: 20 s max** (against slowloris).
* Cap on simultaneous connections: `web.max_connections` (1024) and `agents.max_connections`
  (20,000, one long-poll per agent); beyond it, the connection is closed immediately (warning logged).
* HTTP/2: 64 simultaneous streams per connection.
* **Startup warnings** for any risky configuration: LDAP without TLS or without certificate
  verification, UI over HTTP without a trusted proxy, non-`Secure` cookies, `initial-admin-password`
  still present, agent certificates > 825 days.

### 5.5 Rights

An account's rights are the **sum** of those of its role and its user groups.

| Role | Rights |
|---|---|
| `admin` | Everything. Only this role manages user groups, backups and mandatory two-factor authentication, and reads the server's technical log |
| `operator` | Read and change hosts, patches, containers, scheduling and alerts on the whole fleet; read the audit |
| `viewer` | Read these five sections on the whole fleet |
| `custom` | None: only those of its groups |

A **user group** (Users → User groups) gives, for each section, *none*, *read* or *read and change*. The
first five apply to the whole fleet or to some **host groups**:

| Section | Changing allows you to |
|---|---|
| Hosts, groups, software | add, enrol, sort, annotate, delete |
| Tasks | scan, patch, repair, reboot, cancel |
| Containers | enable Docker on a host, update containers |
| Scheduling and bans | change policies, ban or allow an update |
| Alerts | mark as resolved |
| Audit | (read only) |
| Settings | notifications, agent addresses, state of the integrations (only administrators can configure them) |
| Accounts | manage accounts; never by granting or touching rights you do not have yourself |

* Any right on hosts includes reading them. A host outside the scope appears nowhere (lists, search,
  counters, alerts, software) and answers 404 or 403.
* Anything that affects the whole fleet (global policy, creating a host group, host without a group)
  requires the right on the **whole fleet**.
* Every request reads the rights from the database again: a change takes effect at once, without signing in again.

---

## 6. Agent ↔ server protocol (7171)

All payloads are JSON; the types are defined in `crates/common/src/lib.rs`
(`PROTOCOL_VERSION = 1`).

| Method | Path | Auth | Body / response |
|---|---|---|---|
| GET | `/api/v1/ca` | none | CA PEM |
| POST | `/api/v1/enroll` | token | `EnrollRequest{token, hostname, os, csr_pem, agent_version}` → `EnrollResponse{host_id, cert_pem, ca_pem}`; **409** `{error, code:"already_enrolled", host_id}` if the token has already been used |
| GET | `/api/v1/hello` | mTLS | 204: certificate recognised (trial of a new agent, § 7.5) |
| GET | `/api/v1/poll?wait=50&jobs=3,7` | mTLS | `PollResponse{jobs:[Job{id, kind, not_after?}], settings:{scan_interval_minutes, docker, servers[]}}` — blocks for up to 55 s if there is nothing. `jobs` (agent ≥ 0.3.2): jobs received and not finished, see § 9 |
| POST | `/api/v1/inventory` | mTLS | `Inventory{hostname, os, os_info, ip_addresses, packages[], updates[], reboot_required, agent_version, collected_at, warnings[], disks[]}` → 204 |
| POST | `/api/v1/jobs/{id}/start` | mTLS | 204, or **409** if the job has been cancelled in the meantime |
| POST | `/api/v1/jobs/{id}/progress` | mTLS | `JobProgress{at, text, step?, done, total}` → `ProgressAck{resync}`; **409** if the job is no longer running |
| POST | `/api/v1/jobs/{id}/result` | mTLS | `JobResult{outcome, output, applied[], failed[], reboot_required, rebooting}` → 204 |
| GET | `/install.sh`, `/install.ps1` | during an installation | installation scripts |
| GET | `/downloads/{file}` | mTLS, or during an installation | agent binaries/packages from `downloads_dir` |
| GET | `/api/v1/downloads` | during an installation | list of available files |

Job types (`JobKind`, serialised with `"type"`):

```json
{"type":"scan"}
{"type":"reboot"}
{"type":"upgrade","scope":"security","reboot":"if_required",
 "exclusions":["linux-image*","KB5034441"],"sources":["apt"],"only":[],
 "blocked":["prerelease","major"],"autoremove":false}
{"type":"containers","only":["app-web-1"],"exclusions":["docker:postgres*"],"cleanup":false}
{"type":"check","checks":[{"type":"service","name":"nginx"},{"type":"port","port":443},{"type":"web","url":"https://localhost/"}]}
{"type":"disk_tools"}
```

* `scope`: `all` | `security`
* `reboot`: `never` | `if_required` | `always`
* `exclusions`: policy exclusions **+ host bans**; case-insensitive match on the id, the name or one of
  the KBs; trailing `*` = prefix
* `sources`: `apt`, `windows_update`, `winget` (empty = all)
* `only`: explicit list of identifiers (ignores scope and sources, **not** bans)
* `blocked`: banned categories (see 8.4), evaluated again by the agent on its fresh list; a banned
  update is never installed, even if it is in `only`. The job log lists the updates left out
  (`✗ bannie : nom (raison)`, meaning "banned: name (reason)").
* `autoremove`: Debian, `apt-get autoremove` after a **successful** patch (see 7.2).
* `not_after` (on `Job`): end of a scheduled patch's maintenance window; used by the agent to decide
  on a reboot after resuming an interrupted patch.

Fields added in 0.1.2 (all optional, ignored by an older agent or server):
`Inventory.disks[{mount, total_bytes, free_bytes}]`, `AvailableUpdate.held` (package held by
`apt-mark hold`), `InstalledPackage.user` (Windows application installed for a single user).
In 0.1.3: `Inventory.boot_time` and `Inventory.failed_units`.
In 0.3.0: `Inventory.docker` (`DockerReport`: cause of the problem, points checked, containers) and the
`containers` job, never sent to an older agent.
In 0.3.4: `settings.servers` (server addresses, see 5.3 bis).
In 0.3.10: `Inventory.self_update` and the `agent{version, file, sha256}` job, sent only to an agent that
announces it (see 7.5).
In 0.3.13: `Inventory.hardware` (processor, cores, threads, memory).
In 0.3.14: `Inventory.repos` (apt repositories), `Inventory.smart` (physical disks), `Inventory.hooks` (the agent can run
scripts and check services; `false`: it refuses scripts), `AvailableUpdate.repo` and `source_package`, the
`before` and `after` fields of the `upgrade` job, and the `check` and `disk_tools` jobs. An older agent receives neither scripts nor these two jobs.

**Live log** (0.2.0): during a patch, a repair or the resumption of a patch, the agent sends what has
changed every second. `text` replaces the end of the log from byte `at`; `step` is `refresh`,
`download`, `install` or `cleanup`; `done`/`total` count the updates.
If the server does not have the beginning (it has restarted), it answers `resync: true` and the agent
sends everything again.
This is a convenience: the final result is authoritative and always contains the full log.
Compatibility: an earlier server answers 404 and the agent then stops sending; an earlier agent sends
nothing, the patch page says so and shows the log at the end.
Windows Update installs everything in a single batch: its counter stays at 0 until the batch ends.
winget counts application by application.

**Only one active wait per host**: a new `/poll` request from a host dismisses the previous one, which
answers at once with an empty list **without taking a job**. Otherwise, after a power or network cut,
the wait opened before the cut stayed alive on the server for up to 50 s: it took the next job and
wrote it to a dead connection, and the job stayed "sent" for 10 min before being queued again. In any
case, a given job can only leave once (`UPDATE … WHERE status = 'queued'`) and only start once
(`/start`).

Robustness: the agent restarts the long-poll with exponential backoff (5 s → 120 s); sending a result
is retried 30 times (backoff up to 5 min). A job that was "sent" but never started (agent restarted) is
**queued again** after 10 min.

---

## 7. Agents: Debian and Windows

### 7.1 Common

* Single binary `homeostat-agent` (~6 MB), no dependencies.
* Commands: `run`, `enroll --server --token --ca-fingerprint [--force]`, `inventory [--refresh]`
  (local JSON, without a server — useful for diagnosis), `status`, and on Windows `service install|uninstall|start|stop`.
* Scans and jobs run **sequentially** (internal lock): never two `apt`/WUA at the same time.
* After each patch: the result is sent, **then** a new scan runs and the inventory is sent, then the
  reboot if any (60 s delay to let the messages go).

| | Debian | Windows |
|---|---|---|
| Execution | systemd service `homeostat-agent` (root) | `HomeostatAgent` service (LocalSystem), automatic restart on failure |
| Config | `/etc/homeostat/agent.toml` | `C:\ProgramData\Homeostat\agent.toml` |
| Key / certificates | `/var/lib/homeostat-agent/` (0700, key 0600) | `C:\ProgramData\Homeostat\` (ACL SYSTEM + Administrators) |
| Logs | `/var/log/homeostat-agent/*.log` (14 d) + `journalctl -u homeostat-agent` | `C:\ProgramData\Homeostat\logs\` (14 d) |

### 7.2 Debian (13 "Trixie" and 12, amd64 and arm64)

* **Inventory**: `dpkg-query -W` (`ii` and `hi` packages, version, architecture, maintainer, project page
  if it is on GitHub, in that case with its repository according to `apt-cache policy`), `/etc/os-release`,
  `/etc/debian_version`, running kernel, processor (`lscpu`), memory (`/proc/meminfo`), **disk space** of `/`, `/boot` and `/var` (`df -P -B1`,
  a mount point is only listed once).
* **Available updates**: `apt-get update` then an `apt-get -s dist-upgrade` simulation, parsing the
  `Inst package [old] (new origin [arch])` lines. **Security** = origin containing `security`
  (e.g. `Debian-Security:13/stable-security`). New dependencies (without an installed version) are not
  listed: they are pulled in automatically.
* **Repositories** (agent ≥ 0.3.14): those declared by `sources.list` and `sources.list.d`, as apt reads them
  (`apt-get update --print-uris`, `apt-get indextargets`), with their file. A repository carries apt's error if it did not answer at the
  last refresh. The repository of each update comes from `apt-cache policy`. A password found in an address
  is never sent. Homeostat does not change any repository.
* **Held packages** (`apt-mark hold`): apt leaves them out of its simulation, so they used to disappear
  from the list. The agent reads `apt-mark showhold` and, if there are any, runs another simulation with
  `-o APT::Ignore-Hold=1` to find their new version. They are reported with `held = true`:
  shown as "**held on the machine**" (not eligible, never installed, even if selected). To release
  them: `apt-mark unhold <package>` on the machine.
* **Installation**:
  * no restriction → `apt-get dist-upgrade`;
  * otherwise → `apt-get install --only-upgrade <eligible packages>`.
  * Options: `DEBIAN_FRONTEND=noninteractive`, `--force-confdef --force-confold` (locally modified
    configuration files are kept), `DPkg::Lock::Timeout=600` (waits for `unattended-upgrades`),
    `NEEDRESTART_MODE=l`.
  * Before each patch, if `dpkg --audit` is not empty: `dpkg --configure -a` (previous installation left
    unfinished), even when no update is eligible.
  * apt and dpkg run in a **transient systemd unit** `homeostat-patch-<job>`
    (`homeostat-patch-<job>-configure` for `dpkg --configure -a`, `homeostat-repair-<job>` for a
    repair), outside the agent's cgroup:
    `systemd-run --unit=… --service-type=exec -p RemainAfterExit=yes
    -p StandardOutput=append:<data>/tmp/<unit>.log -p StandardError=append:<data>/tmp/<unit>.log`.
    * **No `--pipe`**: with a pipe to the agent, the agent's death closed the reader and the next write
      made dpkg fail ("Sub-process /usr/bin/dpkg exited unexpectedly"). The output goes to a file,
      which the agent reads at the end (or after a restart).
    * **No `--wait` and no `--collect`**: the agent follows the unit with `systemctl show
      -p ActiveState,SubState,Result,ExecMainCode,ExecMainStatus` every 2 s. `RemainAfterExit` keeps the
      unit after it ends so that its **real exit code** can be read; the agent then removes it
      (`systemctl stop` + `reset-failed`).
    * An unreadable answer from `systemctl` ("Failed to connect to system scope bus", during an update
      of the systemd package) does **not** mean "finished"; a unit unknown to systemd must be so
      **3 times in a row** before it is considered gone (the outcome is then established from the dpkg
      state alone).
    * Without systemd (container), direct execution.
  * Outcome = **real dpkg state before/after** (`dpkg-query`), including when apt fails midway: a package
    that is unpacked but not configured (`iU`, `iF`) is not counted as applied; added dependencies and
    removed packages are listed in the log.
  * A job is only **successful** if all eligible updates are applied **and** `dpkg --audit` is empty.
  * **Cleanup** (`autoremove` policy option, **off by default**): only after a **successful** patch,
    `apt-get autoremove` in the `homeostat-patch-<job>-autoremove` unit (old kernels, dependencies no
    longer needed). Removed packages are listed in the job. If `dpkg --audit` is no longer empty
    afterwards, the job is marked as failed; an `autoremove` that returns a non-zero code is reported in
    the log (`AVERTISSEMENT`, i.e. warning) without failing the patch.
* **Refresh**: `apt-get update -o APT::Update::Error-Mode=any`. apt returns 0 even when repositories
  fail; the agent also parses the final messages (`E:`, `W: Failed to fetch`,
  `W: Some index files failed…`). `Err:` lines alone are ignored (attempts at index variants followed by
  a success). On error: `Inventory.update_error` is set, the server **keeps the last known list**, shows
  "list not refreshed since …" and puts the host in the `error` state; the scan is marked as failed and
  **no patch starts** until the list is fresh.
  Same treatment if the `apt-get -s dist-upgrade` simulation fails (broken dependencies).
  The inventory sent just after a patch is computed **without** `apt-get update`
  (`Inventory.refreshed = false`): as long as a repository error is ongoing, it neither clears it nor
  replaces the list; only a refreshed scan without errors lifts the alert.
* apt **error message** shown in the job and on the host: the `dpkg: error processing …` lines followed
  by their detail line (they **name the package** at fault), then the `E:` lines; failing that, the last
  3 lines of the output.
* **Reboot required**: `/run/reboot-required`, or a newer kernel **of the same flavour** in `/boot`
  (`-amd64`, `-rpi-v8`, `-rpi-2712`…: Raspberry Pi OS installs one kernel per model), or modules of the
  running kernel replaced by others (`raspberrypi-kernel`, without `vmlinuz`), or a
  `linux-image-$(uname -r)` package of a version other than that of the running kernel. The latter is the
  **last** occurrence of `Debian <version>` in `/proc/version` (the first one is that of gcc).
* **Reboot decision** after a patch (`reboot_decision`):
  * never if the patch failed or if `dpkg --audit` is not empty;
  * `if_required` with 0 updates applied: only if **explicitly** needed (`/run/reboot-required`);
  * otherwise according to the policy (`always`: if at least one update was applied or a reboot is required).
* **Reboot**: `shutdown -r +1` (fallback `systemctl reboot --when=+60`).
* **Repair** (`repair` job, **Repair** button of the host): first a **preview** (`dpkg --audit`, dpkg
  state of each package, `apt-get -s -f install`) which counts the packages **to configure** (states
  `U`/`F`/`W`/`t` and `Conf` lines of the simulation), **to reinstall**, to install or update, and **to
  remove**; then **Apply this repair** from the preview job: `dpkg --configure -a` then
  `apt-get -f install`. The server passes on the list of removals from the preview (read from the
  database); if the real repair were to remove other packages, the agent refuses.
  * **Half-installed** packages (`half-installed`, state `H`) or packages marked **reinstallation
    required** (`reinst-required`, error `R`): `dpkg --configure -a` cannot finish them ("package … is
    not ready for configuration"). They are added to the command:
    `apt-get -f install --reinstall <packages>` (preview included).
  * A repair is only **successful** if `dpkg --audit` is empty **and** `apt-get check` returns 0.
* **Agent stopped during a job**: the running job is recorded in `<data>/current-job.json`, and the state
  of the packages before the patch + the targeted updates in `<data>/tmp/homeostat-patch-<job>.json`.
  At the next start, before any other job, the agent **resumes**: it waits for the units that are still
  active to end, reads their log and exit code, compares the dpkg state with the earlier one and
  reports the **real outcome** — a patch that ended properly while the agent was away is
  **successful**. The **reboot** then follows the same rule as a normal patch (`if_required`/`always`
  policy, remembered in `current-job.json`), provided it is still **within the maintenance window**
  (`not_after` of the scheduled job; for a manual patch, 4 h after it started); beyond that, it is only
  reported, to be started from the console.
  Repair interrupted during `dpkg --configure -a`: `apt-get -f install` had never been started; the agent
  **resumes the repair** (same approved removals, remembered in
  `<data>/tmp/homeostat-repair-<job>.json`), then checks `dpkg --audit` and `apt-get check`. If the system
  is still inconsistent: failure "incomplete repair — run "Repair" again". If nothing had been started
  (stop during `apt-get update`) or without systemd, the job is marked as **failed** ("interrupted")
  with the `dpkg --audit` state. The marker is only removed once the result has been sent: another stop
  during the resumption restarts it.

### 7.3 Windows (10, 11, Server 2016 → 2025)

* **Inventory**: `HKLM\…\Uninstall` registry (64-bit and 32-bit views), excluding `SystemComponent=1` and
  patches (`ParentKeyName`); OS from `CurrentVersion` (Windows 11 detected by build number ≥ 22000);
  disk space of local volumes (`Win32_LogicalDisk`, `DriveType=3`), processors (`Win32_Processor`) and
  memory (`Win32_OperatingSystem`).
* **Per-user applications**: the agent runs as **SYSTEM**; applications installed in a user's profile
  (`HKCU\…\Uninstall`: Teams, Zoom, VS Code "user setup", Chrome without admin rights…) are invisible to
  its winget. They are read from the **loaded** hives
  `HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Uninstall` (users signed in at the time of
  the scan), marked "user <account>" in the Applications tab, and the inventory carries the warning
  "N application(s) installed for a single user (…): not updated by Homeostat". **They are not
  updated**: updating them would mean running winget in the user's session (decision postponed). Signed
  out = applications not listed.
* **Windows Update**: `wu_scan.ps1` script → `Microsoft.Update.Session` /
  `Search("IsInstalled=0 and IsHidden=0 and Type='Software'")`. Security = *Security Updates*,
  *Critical Updates* or *Definition Updates* (Defender) category (**GUID**, therefore independent of the
  language) or MSRC severity set. Respects the machine's WU configuration (WSUS/GPO included).
* **WU installation**: `wu_install.ps1` searches again, filters by **UpdateID**, accepts the EULAs,
  downloads, installs, returns the code for each update (2 = OK, 3 = OK with errors, 4 = failed,
  5 = cancelled) and the `RebootRequired` flag.
* **winget**: located in `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*\winget.exe`
  (not in the SYSTEM account's PATH). Detection with `winget upgrade --include-unknown` (parser that
  tolerates localised headers), installation package by package:
  `winget upgrade --id <Id> --exact --silent --accept-package-agreements --accept-source-agreements`.
  Code `0x8A150109` = installed, reboot required.
  *winget is not officially supported on Windows Server 2019 and earlier: the agent reports it as a
  warning and carries on with Windows Update.*
* **Reboot required**: `WindowsUpdate\Auto Update\RebootRequired` and
  `Component Based Servicing\RebootPending` keys, + WUA result.
* **Reboot**: `shutdown.exe /r /t 60 /d p:2:17`.
* The PowerShell scripts are **embedded in the binary**, written to `ProgramData\Homeostat\tmp` with a
  UTF-8 BOM, run with Windows PowerShell 5.1 (`-ExecutionPolicy Bypass`), then deleted.

### 7.4 Docker Compose containers (Debian, agent ≥ 0.3.0)

Enabled host by host: **This machine has Docker** box when adding it, or the **Containers** tab afterwards.
At each scan, the agent then looks for the `docker` command, the `/var/run/docker.sock` socket, the service
answering behind it and Docker Compose version 2. If one is missing, the tab shows what was looked for and
where, what is missing, the commands to fix it, and offers to turn Docker management off:

| Cause (`issue`) | Meaning |
|---|---|
| `not_installed` | neither command nor service |
| `stopped` | Docker installed, the service does not answer |
| `compose_missing` | Docker running, Compose 2 missing |
| `rootless` | only a Docker started by a user account was found |

A "Docker not found or stopped" alert opens and the `host.docker_missing` event is sent once.

**Detection**: the fingerprint of the tag in the registry is compared with that of the image in service.
Registries are queried at most once an hour (less often beyond 10 images: they limit requests), even if the
check frequency is shorter; **Scan** queries them right away. Private registry: the agent uses root's
credentials (`sudo docker login …`).

Homeostat follows the tag in the Compose file and never changes it: `postgres:16` receives 16.x, not 17. Not
updated, with the reason shown: containers started without Compose, images built locally or pinned by
fingerprint, stopped services.

**Update**, service by service: `docker compose pull`, then `docker compose up -d --no-deps`, each in its own
systemd unit (an agent restart does not interrupt it, the update is resumed). The container must then stay up
for 15 s without restarting and, if it has a health check, pass it (5 min max). Otherwise the previous image,
kept as `homeostat-precedent/<project>-<service>`, is put back into service, the job is marked as failed, and
that version is marked **Rejected**: it is no longer offered automatically, the next one will be. With "Clean
up after a successful patch", the rejected image is removed after the rollback.

Running containers that share a service's network (`network_mode: service:…`) are recorded before it is
replaced, then recreated, including after the machine loses power in the middle of an update. If one of them
cannot be, the job is marked as failed. A container whose network has disappeared, whatever the cause, is
marked **To recreate** and opens a critical alert with the command to run.

> Rolling back restores the **image**, not the **data**: a database migrated by the new version does not go
> back. Ban the services concerned, or back them up first.

**Banning**: button on the container's line, or a `docker:` pattern in a policy's exclusions, on the name, the
service or the image (`docker:postgres*`). The *security only* scope does not apply to containers: a registry
does not say whether an image fixes a vulnerability.

---

### 7.5 The agent updating itself (agent ≥ 0.3.10)

`agent` job, started only on request. The server gives the version, the file in `downloads_dir` and its SHA-256,
read again when the job is delivered.

1. The agent in place waits for the running job or scan to end, downloads the file from 7171 and checks the fingerprint.
2. It tries the new one alongside: `--version`, then `homeostat-agent check`, which contacts the server
   (`GET /api/v1/hello`) with the machine's configuration and certificate. A failure here changes nothing.
3. A copy of the agent in place (`<data>/update/previous`) makes the swap outside the service: systemd unit
   `homeostat-agent-update-<job>` on Debian (`apt-get install` of the `.deb`, or the binary alone if the server has no
   `.deb`), detached process on Windows (service stopped, exe replaced, service restarted).
4. It waits 120 s for the new agent to reach the server. Otherwise it puts the old executable back and restarts the service.
5. The agent in service at the end sends the outcome, with the log of the swap, then deletes `<data>/update/`.

* **Several hosts**: one trial host per system, preferably online. The other jobs carry `after_job`: they are only
  delivered once it has succeeded, and cancelled otherwise.
* **"Old" agent**: version older than the server's. `self_update`, in the inventory, says whether the agent can
  replace itself: running as a service, and on Debian in `/usr/bin`.
* After a rollback on Debian, dpkg keeps the number of the new version although the old binary is in place. The next
  attempt reinstalls the package (`--reinstall`).
* Machine losing power during the swap: the outcome depends on the version running when it comes back.

## 8. Update policies and scheduling

### 8.1 Inheritance

```
host (if set)  >  host's group (if set)  >  global (always present)
```

In the UI: *Scheduling* (global + list of specific policies), the **group** page, the **Policy** tab of a
host. "Go back to inheritance" deletes the specific policy.

### 8.2 Fields

| Field | Values | Effect |
|---|---|---|
| `mode` | `manual` / `instant` / `scheduled` | Trigger (see below) |
| `days` | 1 (Monday) … 7 (Sunday) | Days of the scheduled slot |
| `time` | `HH:MM` | Time of the slot, in `timezone` |
| `timezone` | IANA (`Europe/Paris`…) | Daylight saving changes handled correctly |
| `update_scope` | `all` / `security` | Scope |
| `reboot` | `never` / `if_required` / `always` | Reboot after a patch |
| `sources` | `apt`, `windows_update`, `winget` | Sources concerned (empty = all) |
| `exclusions` | patterns (comma / line) | E.g. `linux-image*`, `KB5034441`, `Mozilla.Firefox` |
| `blocked` | categories (see 8.4) | Never installed; default: `drivers` |
| `scan_interval` | 5 … 10080 min | "Check frequency": 5 min, 30 min, 1 h, 1 day or custom. A change is taken into account within one or two minutes |
| `window_minutes` | 30 … 1440 min (120) | Maintenance window of a scheduled slot (see 9) |
| `autoremove` | boolean (no) | Debian: `apt-get autoremove` after a successful patch ("Clean up after a successful patch"); also removes the previous image of an updated container |
| `containers` | boolean (no) | Update containers too, in automatic or scheduled mode (see 7.4) |

### 8.3 Modes

* **Manual**: nothing automatic. Updates are visible; the operator clicks *Patch*, *Install selection*
  (updates chosen one by one), or starts a group action (selection of hosts or whole group).
* **Automatic** (`instant`): the agent checks at the chosen frequency and what it finds is installed at once,
  according to the scope (*all* or *security only*). At each pass of the scheduler (30 s), if the host has at least one
  **eligible** update (scope + sources + exclusions) and no active patch, a job is created.
  Safeguards: no restart for `retry_after_failure_minutes` if the last patch failed; no new job until the
  post-patch inventory has been received.
* **Scheduled**: a job is created when the local time enters `[time, time + 59 min]` on a selected day
  (compared to the second: never before `time`, not even by a few seconds) — the 59 min window makes it possible to
  **catch up** on a slot if the server was restarting right on time. Each slot is only triggered once per host
  (`last_schedule_slot`).
  The agent refreshes the sources before installing: updates that appeared after the last scan are included.
  Scheduled/automatic jobs left in the queue for more than 24 h (host off) are cancelled.

### 8.4 Banning updates

Two combined mechanisms, applied **both** by the server (display, counters, eligibility for
automatic/scheduled modes) and by the agent (at installation time, on the fresh list):

1. **Banned categories** (`blocked`), carried by the policy and therefore inherited
   host > group > global (the most specific policy replaces the others entirely):

| Category | Detection |
|---|---|
| `prerelease` | `alpha`, `beta`, `rc`, `pre`, `preview`, `nightly`, `dev`, `canary`, `insider`, `snapshot`, `unstable` in the new version or the winget Id, or short form `134.0b3` |
| `windows_preview` | WU: title "Preview" / "Préversion", or optional non-security update (`BrowseOnly`) |
| `drivers` | WU: `Type = 2` (driver). Banned by default |
| `major` | first numeric component of the version increases (Debian epoch ignored; date versions ≥ 1990 ignored). WU: feature updates |
| `kernel` | APT: `linux-image-*`, `linux-headers-*`, `linux-modules-*`, `linux-kbuild-*`, `linux-signed-*`; Raspberry Pi: `raspberrypi-kernel*`, `raspberrypi-bootloader`, `raspi-firmware` |
| `backports` | APT: `~bpo` in the version, or origin `backports` / `testing` / `unstable` / `experimental` / `sid` |

   An update can belong to several categories (e.g. `140.0b3`: beta + major); the first banned one
   gives the reason shown.

2. **Bans per host** (`host_bans` table): pattern on the Id, the name or a KB (trailing `*` = prefix),
   with a note, author and date. **Ban** button on each line of the *Updates* tab (winget Id / APT
   name / first KB), **Allow** to undo it, or free text in the host's own list of bans. `*` alone is
   refused (use manual mode).

Banned updates stay visible (**banned** badge + reason), cannot be selected, and count neither in pending
updates nor in automatic/scheduled triggers. The `updates.banned` column is recomputed at every inventory,
policy change (global → all hosts, group → its members, host → that host only), group change, group deletion
and when a ban is added or removed.

### 8.5 Scripts and service checks

**Scripts** tab of a host, or page of a group (agent ≥ 0.3.14). Reserved to **administrators**, for reading as well as
changing: a script runs as root, or as SYSTEM on Windows. The settings of a host replace those of its group
entirely. The audit records each change (`hooks.updated`, `hooks.deleted`) without the text of the scripts.

* **Script before**: run only if there is an update to install. If it fails, the patch is cancelled.
* **Script after**: run even if the patch or the script before fails, and before a reboot. `HOMEOSTAT_RESULT` is
  `success`, `failed` or `cancelled`. If it fails, the patch is marked failed and the machine does not reboot. It also runs when an
  interrupted patch is resumed.
* Bash on Debian, PowerShell on Windows, 30 minutes at most, output in the patch log. `HOMEOSTAT_STAGE` (`before` or
  `after`) and `HOMEOSTAT_JOB` (number) are set too.
* **Refusing scripts on a machine**: `scripts = false` in its `agent.toml`. A patch with scripts fails there, without installing
  anything. The same goes for an agent too old to run them.
* **Checks** (optional, 20 at most): service running, port open on the machine, web page answering (code
  below 400, certificate not verified). A `check` job starts after a patch that installed something, or when the machine is back from the reboot
  that followed, and with the *Check* button. It keeps trying for 2 minutes. A failure opens a critical alert and is sent with
  "Patch failed".

---

## 9. Jobs: life cycle

```
queued ──(long-poll)──▶ sent ──(/start)──▶ running ──(/result)──▶ success | failed
   │                      │                    │
   ├─(cancelled in UI)──▶ cancelled           ├─(> job_timeout_minutes)──▶ failed "timed out"
   └─(not_after passed)──▶ cancelled          ├─("Abandon" in the UI)──▶ failed "abandoned"
                          └─(> 10 min without /start)──▶ queued   └─(agent restarted)──▶ real outcome recovered, or failed "interrupted"
```

* **Maintenance window**: a scheduled job has a deadline `not_after` = creation + `window_minutes`
  (policy, 120 min by default). If it has not started in time (host off), it is cancelled ("postponed to
  the next slot") instead of being started when the host is back, for example in the middle of the day.
* A stuck `running` job can be **abandoned** (operator): it is marked as failed and a new patch becomes
  possible again. The agent may still be patching: check the state (inventory, Repair).
* **Machine losing power**: the agent writes the running job and its state to disk (`fsync`) before acting,
  then resumes it or marks it as failed when it is back. If it has lost it, it no longer announces it in
  `/poll`: the server marks as failed any `running` job that is not announced and started more than a minute
  ago, and queues again any `sent` job that is not announced (without waiting the 10 min, which remain for an
  older agent).
* The error shown comes from the dedicated `JobResult.error` field (and not from the last line of the log).

* Only one active job **of each type** per host (duplicate refused: HTTP 409).
* Triggers: `manual` (user), `instant`, `schedule`, `system` (initial scan).
* Each job stores the **full log** (apt / WUA / winget output, truncated to 2 MB keeping the end), the
  list of updates applied, the number of failures, the summarised error.
* A patch has **failed** if a single eligible update could not be applied; the host then goes to the
  **"Error"** state (dashboard) until the next successful patch.

Host states: `pending` (not enrolled yet) · `online` · `offline` (no contact for `offline_after_secs`,
180 s by default; the long-poll guarantees a contact every ~50 s) · `error` (last patch failed, or update
list not refreshed).

**Monitoring** (scheduler, every 30 s) and webhooks (`notify.on_host_events`):

| Event | When | Return |
|---|---|---|
| `host.offline` | no contact for `offline_after_secs` (only once per absence; not during the `offline_after_secs` that follow the server's start) | `host.online` at the next contact |
| `host.disk_low` | when an inventory is received, a volume below its threshold: `/boot*` < `boot_min_free_mb`, other Debian mount < `disk_min_free_mb`, Windows volume < `windows_min_free_mb` (only once as long as it lasts) | alert lifted when there is enough space again |

**Check after a reboot** (any reboot started by Homeostat: after a patch or on request;
agent ≥ 0.1.3):

| Event | When |
|---|---|
| `host.reboot_timeout` | machine not back `reboot_timeout_minutes` (15) after the request. If it answers without having rebooted, a check scan is requested and the alert is sent 10 min later |
| `host.reboot_failed_units` | machine back, but with failed services that had not failed before |
| `host.rebooted` | machine back after a `host.reboot_timeout` alert (a normal return sends nothing) |

* The inventory carries the boot time (`boot_time`) and the failed services (`failed_units`):
  `systemctl list-units --state=failed` on Debian; on Windows, automatic services stopped with an error
  code (except 1077, "never started").
* **Never reported**: `MapsBroker` (offline maps), which stops with an error as soon as it has nothing to do.
  Another service can be ignored host by host from its page (*Ignore on this host*): no more alerts or messages
  after a reboot. The list is in the *System* tab, to have it reported again.
* The reboot is proven by the **change** of boot time, so it does not depend on the clock difference between
  the agent and the server.
* The agent waits for the boot to finish before reading the services (Debian:
  `systemctl is-system-running --wait`, 2 min max; Windows: 4 min after boot).
* The outcome is added to the job log, the audit and the host's page ("Last reboot"). Failed services stay
  displayed as long as they are failed. A host that has not come back is `error` (or `offline`).

The disk alert is also shown on the host's page ("Disk almost full"), in the host list (*disk* badge) and on
the dashboard, **before** a patch fails for lack of space.
Every event is recorded in the audit.

### Console alerts

The **Alerts** page is independent of notifications. Alerts are derived from the state of the hosts, with at
most one open per host and per type:

| Type | Severity |
|---|---|
| Last patch failed, service check failed, machine not back from a reboot, container to recreate, disk reporting its own failure | critical |
| Offline, update list not refreshed, disk almost full or to watch, end of support of the system, failed services, Docker not found or stopped, containers not updated | warning |

An alert closes by itself when the problem disappears. An operator can **mark it as resolved**: it does not
open again as long as it is the same incident, but a new failure opens another one.

### Notifications

**Settings → Notifications**: as many notifications as you like, each with its own events and a test button.

| Channel | Settings |
|---|---|
| E-mail | SMTP server, port, encryption (STARTTLS 587, TLS 465, none), optional username and password, sender, recipients |
| Discord | URL of the channel's webhook |
| Telegram | bot token, chat identifier |
| ntfy | server, topic, optional token |
| Gotify | server, application token |
| Webhook | URL; receives the JSON described below |

Events to choose from: patch failed, patch successful, host offline and back, disk almost full or in bad condition,
end of support of the system, reboot,
Docker not found, server backup failed, new version on GitHub, weekly summary.

* Events are grouped for 5 s; beyond 3, a single message summarises them (`"event":"digest"` for a webhook).
* A failed delivery is retried after 15 s then 2 min, unless definitively refused. The last delivery and the
  last error are shown on the notification.
* Passwords, tokens and webhook URLs are in the database (to be protected along with its backups) and are never
  returned by the API. Changing a notification's server requires entering its secret again.
* STARTTLS is required when chosen: nothing is sent in clear text if the server does not offer it.

**Weekly summary**: one message a week to the notifications that have this event (off by default), on Monday at 8 am unless
set otherwise (*Day and time*, or *Send now*). It gives the patches that succeeded and failed over the last 7 days, then
the machines that are offline, failed, almost out of disk space or with a disk in bad condition, with services not answering, near end of support, with an exploited vulnerability to fix, with updates pending or to reboot. It covers the whole
fleet.

### Disk health

Read every 6 hours at most (agent ≥ 0.3.14), in the **System** tab. Nothing is read in a container or on a virtual
disk.

* **Debian**: `smartctl`, from the `smartmontools` package, available in Debian's repositories. If it is missing on a machine with a readable disk (not an SD card or a USB stick), a button
  installs it: *Disk health* panel, or group action of the **Hosts** page (`disk_tools` job). Homeostat never installs it
  on its own. A sleeping disk is not woken up. The package also starts `smartd`: if it stops with an error for lack of a disk to
  watch, its service is disabled, and the job says so. Wear is not shown if `smartctl` does not know the disk model.
* **Windows**: `Get-PhysicalDisk` and its reliability counters, with nothing to install.

| Verdict | When |
|---|---|
| Failing | the disk reports its own failure, or a critical warning (NVMe) |
| To watch | reallocated, pending or unreadable sectors, media errors, wear of 90% or more, warning from Windows |

A notification is sent when a disk moves to one of these states (`host.disk_failing`, "Disk" event).

### End of support

Homeostat knows when free security fixes end for Debian 10 to 13, Windows 10 and 11, and Windows Server 2008 R2 to 2025. It is shown in
the **System** tab. An alert opens 90 days before, and a notification is sent at that time, then on the date
(`host.support`). Debian: the date is that of the LTS team. Windows: paid fixes (ESU) are given separately. The dates are in
`crates/server/src/support.rs` and follow the versions of Homeostat.

### Maintenance mode

*Maintenance* button on the host page (*Alerts* right), up to 30 days through the API. Until it ends:

* no alert opens and no problem notification is sent for this host; alerts already open close as usual;
* it no longer counts in "Problems" in the Homepage widget, and this host's Zabbix triggers stay quiet;
* automatic and scheduled patches **keep running**.

When it ends, anything still wrong appears in *Alerts*. A message is also sent for a machine still offline, a disk almost
full or a reboot that did not complete, but not for a patch that failed during maintenance. Start and end are in the audit (`host.maintenance`).

### Webhook

The webhook in `server.toml` (`[notify]`) remains available alongside these notifications. JSON payload (`text` field for
Slack/Mattermost/Teams, `content` for Discord):

```json
{"event":"host.offline","text":"🔌 Homeostat — srv-01 offline (last contact …)",
 "content":"…","host":"srv-01","last_seen":"2026-12-21T23:02:52Z"}
```

A *Webhook* notification also receives `backup.failed` (`error`) and `backup.local` (`detail`: backup made on the
server's disk, when taking over a folder set in 0.3.4).

`host.disk_low` adds `"alerts":["/boot: 120 MiB free of 470 MiB (minimum 200 MiB)"]`.

`release.available` (GitHub integration) carries `project`, `version` and `url`. `report.weekly` carries the summary in `text`.

### Integrations

**Integrations** page: external services connected to the server. Calls come from the **server**, never from the
agents. Everything is off by default, and a disabled service is not contacted. Each card gives the last successful
contact and the last error. Only an administrator configures an integration; every change is audited.
Tokens are encrypted with `pki/secrets.key` and do not come out in the API, the logs or the audit. An integration
that is down stops neither the agents, nor patches, nor the interface.

### Vulnerabilities (CVE)

Each pending update carries the vulnerabilities it fixes, with their CVSS score and the word "Exploited" if CISA has seen
attacks. Once a day the server downloads **whole public lists** and does the matching itself: neither the
names of the machines nor their packages leave it.

* **Optional**: nothing is downloaded until an administrator turns it on in **Integrations**. Volume: 100 MB a day with
  Debian machines; with Windows machines, 200 MB the first time, then 50 MB a day. Memory: about 100 MB more
  during the download, 20 MB afterwards. Disk: 100 MB while the lists are read.
* **Debian**: OSV list of all Debian releases, taken from Debian's security tracker; only those of the fleet are kept. A vulnerability
  is shown if the fixed version lies between the installed one and the one offered. Those Debian considers unimportant are
  left out. Only agents ≥ 0.3.14 send the source package this needs.
* **Windows**: MSRC bulletins of the last 4 months, by KB number. The current month is read again every day, the others every week. Nothing for winget.
* **Outgoing access from the server**: `osv-vulnerabilities.storage.googleapis.com`, `raw.githubusercontent.com`, `api.msrc.microsoft.com`, over HTTPS.
* An unchanged list is not downloaded again. Source unreachable: new attempt 2 hours later. Unreadable answer: the next day. The previous lists stay in use.
* A list its source no longer maintains (Debian: more than 14 days old; CISA: more than 60) is refused, with its date in *Last error*.
* **Retention**: 7 days at most, adjustable from 1 to 90 (`keep_days`). Each download replaces the previous list. A list
  that was not renewed within this time is deleted, with the vulnerabilities it showed: server without outgoing access, Debian release
  no longer in the fleet, old Windows bulletin.
* *Disable* deletes the lists and stops the downloads.

### GitHub

Reports that a project has published a version that the package's repository does not offer yet. **Nothing is
installed**: a package taken from GitHub does not go through the repository's signature. The host keeps its "up to
date" state and its counter.

* **Followed projects**: a project (`owner/project`) and the installed packages to compare. Homeostat suggests
  packages that come from a repository other than Debian, Ubuntu, Proxmox or Raspberry Pi and whose page is on GitHub
  (agent ≥ 0.3.8); a project can also be added by hand, with any agent.
* **Check**: once a day per project, at a varying time, or "Check now". `releases/latest`, or the highest version
  among the last 20 if pre-releases are included.
* **Limits**: 60 requests per hour and per IP address without a token, 5,000 with one. Limit reached: no more requests
  until the time given by GitHub, even by hand. GitHub unreachable: another attempt after about an hour, the last
  result stays displayed with its date.
* **Comparison**: on numbers only, without the project name, "v", epoch or Debian revision. `v1.2.3-BETA` therefore
  equals `1.2.3`. A tag without a number (`nightly`, a date) is shown without a conclusion. Nothing is announced if apt
  already offers this version or a newer one.
* **Ignore this version** hides it on all hosts until the next one.
* **Homeostat itself**: its version is shown under the logo, followed by "up to date", "… available" or "not
  verified". A click opens the details: result, reason for a failure, "Check now", what is new in every version
  released since the installed one and, for an administrator, the update command (Debian package or Docker,
  depending on the installation detected; Homeostat does not run it itself). The server asks for the latest Releases of
  `Dii4s/Homeostat` at every sign-in (an attempt less than 5 minutes old is reused) and once a day, whether the
  GitHub integration is enabled or not; an administrator can stop these requests in the same place. No token is used,
  even if the integration has one. Pre-releases are ignored. After three days without an answer, "up to date" is no
  longer claimed. Nothing updates by itself.
* **Notifications**: `release.available`, only once per version, for followed projects as well as for Homeostat.

### Portainer

The Compose file of a stack created in Portainer stays in Portainer's volume: the agent sees its containers but cannot
update them. The server therefore uses Portainer's API (tested with CE 2.45.6). One Portainer corresponds to one host;
the agent is not needed for its stacks.

**Connecting a Portainer**: name, host, address, API key (*My account → Access tokens*).

* An administrator's key gives every right on this Portainer, and therefore on the machine. An ordinary account only
  sees its own stacks, and Portainer may forbid it from redeploying those that mount host folders.
* Certificate not trusted: the connection stops **before the key is sent** and the fingerprint is shown. Once it is
  accepted, only that certificate is allowed; if it changes, nothing more is sent until it is confirmed again.
* Changing the address requires entering the key again. `http://` is accepted, with a warning: the key travels in
  clear text.

**Reading**: stacks and containers every 5 minutes, registries at most once an hour ("Check now" queries them right
away), through Portainer and with its registry credentials.

**Never redeployed**: a stopped stack or one without a running container, a stack written in Portainer's editor and not
deployed from Git, Homeostat's own stack, and Portainer itself (its new version is reported). An image built locally is
not compared with any registry. A stack in which a **banned** container has a new version waits: Portainer downloads all
the images of a stack at once.

**Update** ("Pull and redeploy"), stack by stack in the chosen order (1 to 99, 99 last; to be kept for the reverse
proxy):

1. The stack is read again. The images in service receive a `homeostat-precedent/…` tag: without it, Docker 29 deletes
   them as soon as the download is done. If one is no longer on the machine, nothing is started.
2. Portainer reads the **Git repository** again and recreates **all** the containers of the stack, even those up to date.
   A change to the Compose file that has not been deployed yet therefore goes with it. The stack's variables are sent
   back as they are.
3. Portainer answers before it is finished: Homeostat waits, then looks at the containers. Same criteria as the agent
   (7.4): 15 s without a restart, health check.
4. Failure: the previous images are put back and the stack is redeployed without downloading. The version is **Rejected**:
   never installed by itself again, can be restarted by hand. A deployment that was cut off does not get the version
   rejected. **The data of a database that has already been converted does not go back.**
5. Success: the previous image is removed, unless another container uses it, even a stopped one.

A container that goes through another one's network (`network_mode: "container:vpn"`) is redeployed after it, once its
tunnel (`tun…` or `wg…`) is back up.

**Manual by default**, even if the host's policy is automatic. *Automatic* is enabled stack by stack and then follows the
mode of the host's policy, if that policy updates containers.

**Interruptions.** Homeostat server stopped during a redeployment: when it is back, the real state is read again, the
stack in progress is completed without being requested again, the following ones are reported as not done. A running
redeployment cannot be abandoned. Agent jobs and redeployments do not overlap on the same host.

**Secrets**: the key is encrypted in the database. Stack variables are neither stored nor displayed; their values (4
characters or more) are masked in the container logs included in case of failure.

### Zabbix monitoring

**Integrations → Zabbix**: download the template for your version (7.0 LTS or 8.0), create the token (shown only
once). Each file contains two templates; link **only one** of the two to the host that runs the server:

| Template | In addition to the fleet status | Requires |
|---|---|---|
| **Homeostat native** | systemd service, memory, CPU, space on the data volume | Zabbix agent 2 |
| **Homeostat container** | state, health, restarts, memory, CPU of the container | Zabbix agent 2 with access to the Docker socket (`usermod -aG docker zabbix`) |

Macros to fill in: `{$HOMEOSTAT.URL}` (`https://server:7272`, reachable from the Zabbix server or proxy) and
`{$HOMEOSTAT.TOKEN}`; `{$HOMEOSTAT.CONTAINER}` if the container is not called `homeostat`. The fleet status comes from
`GET /api/monitoring` (`Authorization: Bearer <token>`, read-only, counters and state of the hosts); each Homeostat host
is discovered and monitored (online, updates, security, containers, reboot, disk, last patch, Docker). With automatic
backup, the response contains `backup` (`enabled`, `failed`, `last_ok`). After the server starts, each host keeps its
state from before the stop for `offline_after_secs`, the time it takes for agents to call back. Replacing or revoking the
token cuts off access at once.

As long as `{$HOMEOSTAT.URL}` keeps its original value (`https://homeostat.invalid:7272`, a reserved domain that leads
nowhere), a "Homeostat address not set" alert says so. The template does not check the certificate, the original one
being self-signed. If yours is public: in the template, "Fleet status (raw)" item, tick **SSL verify peer** and
**SSL verify host**; to be done again after each import of the template.

The templates exist in French, English and Spanish. Identifiers, keys, macros and technical names are the same: importing
another language over it changes the texts and keeps the history.

Changing a template: edit `packaging/zabbix/generate.py` (French texts) and `lang.json` (translations), then run
`generate.py` (`python3-yaml`); it writes the six files, embedded in the server. A text without a translation stops it,
and CI checks that the files match.

During maintenance, a host has `maintenance` set to `true` in the response, and its four triggers (offline, disk, last
patch, Docker) stay quiet. The template also works with an older server: the item is then 0.

### Homepage widget

**Integrations → Homepage → Create the block to paste**: the block goes into Homepage's `services.yaml`. It uses its
`customapi` widget, with nothing to install. The token is shown only once, is only good for this reading and is separate
from the Zabbix one. The address must be reachable from the Homepage server: it can be changed in the window, before copying the block.

| Box | Number of machines |
|---|---|
| Security | with at least one security update |
| Updates | with at least one update, security or not, or a container to update |
| To reboot | with a reboot to do |
| Problems | offline, last patch failed or disk almost full; not during maintenance |

Homepage shows four boxes at most per widget. Below the boxes, the list of machines needing action (problems first), with a
link to their page.

---

## 10. Web interface and REST API (7272)

### 10.1 Screens (sidebar)

| Menu | Content |
|---|---|
| **Dashboard** | Hosts online, pending updates (including security), reboots required, successful patches over 30 days; hosts by state and by system; 30-day chart of pending updates (one reading per day, from the installation of 0.2.0); latest patches; open alerts. Every figure leads to the filtered list. |
| **Hosts** | Filterable list (name/IP, state, need: updates, security or reboot, OS, group), multiple selection and group actions, including **Change group**. **Export**: the hosts shown, as CSV. **Add a host**: available architectures, installation command, then live progress (agent connected, inventory received, ready). Host page: state, problems to deal with, tabs **Updates** (targeted installation, vulnerabilities fixed, repositories and their state, **Ban** / **Allow**, disks, automatic setting), **Containers** (if Docker is managed), **System** (kernel, processor, memory, boot, end of support, disk health, group, notes), **Network**, **Applications**, **Patches**, **Policy**, **Scripts** (administrators). Actions: Rename (pencil next to the name; the machine's hostname does not change), Scan, Check, Reboot, Repair, Re-enrol, Delete, Patch. |
| **Groups** | CRUD, colour (palette of 40, fine tuning or `#RRGGBB` code, or none; those of other groups are marked), members (*Add hosts*), group policy, *Scan all* / *Update containers* / *Patch all*. Moving hosts to a group that has its own policy shows a warning |
| **Scheduling** | Global policy + table of specific policies with the next run |
| **Software** | Fleet-wide inventory: a program/package → versions present → hosts concerned |
| **Tasks** | Filterable history of patches, containers, scans, reboots and repairs; running ones first. An action on several hosts is a batch: one line with its counts, which can be expanded. Details: steps, progress and **live log**, updates applied, cancelling or abandoning. *Refresh* keeps filters, expanded batches and position |
| **Alerts** | Open and resolved, with severity, duration and who resolved them |
| **Logs** | Audit (filterable); server technical log (admin) |
| **Users** | Accounts: role, groups, activation, reset, removal of two-factor authentication; LDAP/OIDC accounts created automatically. User groups and their rights (5.5) |
| **Integrations** | GitHub (token, followed and suggested projects, check), Portainer (address, key, certificate), Zabbix (templates, token), Homepage (block to paste), vulnerabilities (CVE); state of each service |
| **Settings** | Backup and restore (admin), notifications, agent channel (addresses, fingerprint), mandatory two-factor authentication, state of the authentication providers, downloadable agents |
| **My account** (name at the bottom of the menu) | Two-factor authentication, recovery codes, password |

The menu and buttons follow the account's rights (5.5); the API checks them on its side.

**Language** (System section of the menu, requires the right to change Settings): French, English or Spanish, for the
whole application and every account, without a restart. Pages open elsewhere follow within about fifteen seconds.

Top bar: **global search** (`Ctrl K`) in hosts, packages and tasks, and light / dark switch (choice kept in the
browser, system theme by default).

The fonts (Inter, JetBrains Mono) and icons (Lucide) are embedded: the interface contacts no third-party site.
Licences: `crates/server/ui/LICENCES-TIERCES.txt`.

### 10.1 bis Languages

* The French text in the code is the key. Translations are in `crates/server/lang/en.json` and `es.json`:
  `ui` (interface), `server` (server and agent messages), `scripts` (installation). Without a translation, the French
  text is displayed.
* **Interface**: every text goes through `` T`…` `` or `T('…')` (`ui/i18n.js`). In the key, `{0}` is a value and
  `<1>…</1>` a tag of the sentence. Agreement in number: `plural(n, 'tâche')`, or `many(n) ? … : …`.
* **Server**: messages stay in French in the code and in the database. They are translated on the way out
  (`src/i18n.rs`): API responses, notifications, webhook. What has already been recorded therefore follows a change of
  language too.
* **Remaining in French**: a task's log, written by the agent, the `homeostat-server` and `homeostat-agent` commands, and
  the technical log. List: `packaging/i18n/untranslated.txt`.
* **CI**: `packaging/i18n/check.py` fails if a text has no translation, or if a translation is no longer used.
* **Documentation**: English first (`CHANGELOG.md`, `docs/TECHNICAL.md`), French alongside (`CHANGELOG.fr.md`,
  `docs/TECHNIQUE.md`). `packaging/i18n/docs.py` fails in CI if one has a section, a table row or a list item that the
  other does not.
* **Adding a language**: one file in `crates/server/lang/`, one line in `LANGUAGES` and `CATALOGS` (`src/i18n.rs`).

### 10.2 REST API

Prefix `/api`, JSON, session cookie; `X-CSRF-Token` header for POST/PUT/PATCH/DELETE.

Rights: section and level (5.5), "R" read, "C" change, on the host or group concerned.

| Method | Path | Right |
|---|---|---|
| GET | `/auth/providers` | — |
| POST | `/auth/login` `{username,password}` → the account, or `{mfa:true, ticket}` | — |
| POST | `/auth/mfa` `{ticket, code}` (code from the app, or recovery code) | — |
| POST | `/auth/logout` · GET `/auth/me` (rights included) | signed in |
| POST | `/me/password` `{current,new}` | signed in (local) |
| GET | `/me/mfa` · POST `/me/mfa/setup` `{password}` · `/enable` `{code}` · `/disable` `{password,code}` · `/codes` `{code}` | signed in (local, LDAP) |
| GET | `/dashboard` · `/summary` (menu counters, version and latest Release) · `/search?q=` | signed in, filtered by rights |
| GET | `/alerts?resolved&limit` · POST `/alerts/{id}/resolve` | alerts R · C |
| GET/POST | `/hosts` (`?search&os&group&state`) / `{name, os, group_id, notes}` | hosts R · C |
| POST | `/hosts/bulk` `{host_ids[] \| group_id, action, scope?, reboot?}` → `{created[], skipped[], batch}` (hosts outside the rights ignored) | tasks or containers C |
| POST | `/hosts/group` `{host_ids[], group_id \| null}` → `{moved, skipped}`, one audit line per host | hosts C (host and destination group) |
| GET/PATCH/DELETE | `/hosts/{id}` | hosts R · C |
| POST | `/hosts/{id}/units` `{unit, ignored}` (service no longer to be reported) | alerts C |
| POST | `/hosts/{id}/maintenance` `{until}` (end date, or `null` to end it) | alerts C |
| POST | `/hosts/{id}/token` (new token + commands) | hosts C |
| GET | `/hosts/{id}/repos` (apt repositories and their state) | tasks R |
| GET/PUT/DELETE | `/hooks/{group\|host}/{id}` `{before, after, checks[]}` | admin |
| GET | `/hosts/{id}/packages?search&source` · `/hosts/{id}/updates` · `/hosts/{id}/containers` | hosts · tasks · containers R |
| POST | `/hosts/{id}/actions` `{action: scan\|upgrade\|containers\|reboot\|repair\|agent\|check\|disk_tools, scope?, reboot?, only?[], apply?, from_job?}` | tasks or containers C |
| GET/POST/DELETE | `/hosts/{id}/bans` / `{pattern, note?}` / `/hosts/{id}/bans/{ban_id}` | scheduling C (reading: tasks, containers or scheduling R) |
| GET/POST | `/groups` `{name, description, color?}` · PUT/DELETE `/groups/{id}` (`color`: `gray`, `blue`, `green`, `orange`, `red`, `violet` or empty; absent: unchanged) | hosts R · C (creation and deletion: whole fleet) |
| GET | `/policies` · GET/PUT/DELETE `/policies/{global\|group\|host}/{id}` | scheduling R · C |
| GET | `/jobs?host&status&kind&limit` · `/jobs/{id}` · `/jobs/{id}/live?rev&from` | tasks or containers R |
| POST | `/jobs/{id}/cancel` (waiting: cancelled; running: abandoned → failed, except a Portainer redeployment) | tasks or containers C |
| GET | `/software?q=` · `/software?name=&source=` | hosts R |
| GET | `/audit?q&limit` | audit R |
| GET | `/logs?limit` | admin |
| GET | `/settings` (without the right: version, time zones and agent architectures only) | settings R |
| PUT | `/settings/addresses` `{fallbacks: null \| [..]}` | settings C |
| PUT | `/settings/mfa` `{required: none\|write\|all}` | admin |
| GET/POST | `/contacts` · PUT/DELETE `/contacts/{id}` · POST `/contacts/test` | settings R · C |
| GET/PUT | `/contacts/weekly` `{day, time, timezone}` · POST `/contacts/weekly/run` | settings R · C |
| GET | `/monitoring` (fleet status) | Zabbix token |
| GET | `/homepage` (counters and machines needing action) | Homepage token |
| POST/DELETE | `/homepage/token` | admin |
| POST/DELETE | `/monitoring/token` | admin |
| GET | `/monitoring/templates/zabbix-{7.0\|8.0}[-en\|-es].yaml` | signed in |
| GET | `/integrations` (GitHub projects: admin only) | settings R |
| PUT | `/settings/language` `{language: fr\|en\|es}` | settings C |
| GET/PUT/POST | `/version` · `/version` `{automatic}` (admin) · `/version/check` | signed in |
| PUT | `/integrations/github` `{enabled?, token?}` · POST `/integrations/github/test` · POST `/integrations/github/check` | admin |
| POST | `/integrations/github/projects` `{repo, packages, prereleases}` · PUT/DELETE `…/projects/{id}` · POST `…/projects/{id}/ignore` `{tag}` | admin |
| PUT | `/integrations/cve` `{enabled, keep_days?}` · POST `/integrations/cve/check` | admin |
| POST | `/integrations/portainer/test` `{url, key, fingerprint?, id?}` → version, environments, or fingerprint to accept | admin |
| POST | `/integrations/portainer` `{name, url, key, fingerprint?, host_id, env_id}` · PUT/DELETE `…/{id}` · POST `…/{id}/enable` `{enabled}` | admin |
| GET | `/hosts/{id}/portainer` (stacks and containers) | containers R |
| POST | `/portainer/{id}/check` · `/portainer/{id}/update` `{stacks[]}` | containers C |
| PATCH | `/portainer/{id}/stacks/{stack}` `{auto?, rank?}` | scheduling C |
| GET | `/releases?host=` (versions published and not yet in the repository) | hosts R |
| GET/POST | `/users` · PATCH/DELETE `/users/{id}` · DELETE `/users/{id}/mfa` | accounts R · C |
| GET | `/user-groups` · POST/PUT/DELETE `/user-groups/{id}` | accounts R · admin |
| GET | `/backups` · PUT `/backups/config` · POST `/backups/run` · GET/DELETE `/backups/files/{name}` | admin |
| POST | `/backups/import` (file) → `/backups/open` `{name?, password}` → `/backups/restore` `{id}` · DELETE `/backups/restore` | admin |

Outside `/api`: `/auth/oidc/login`, `/auth/oidc/callback`, `/healthz`, and `/install.sh`, `/install.ps1`, `/downloads/*`, `/api/v1/downloads` when they are needed (§ 5.2).

---

## 11. Authentication: local, LDAP/AD, OIDC

The three methods can be active at the same time.

### 11.0 OIDC: flow protections

* `state` (192 bits) **bound to the browser** by a `homeostat_oidc` cookie (`HttpOnly`, path
  `/auth/oidc`, 10 min): a callback link forged by a third party is refused ("login CSRF").
* `state` is single use and valid for **10 min**, `nonce` verified, PKCE S256, `iss`/`aud`/`exp` checked.

### 11.1 Local accounts

* At **first start**, the `admin` account is created with `auth.local.initial_admin_password` or a random
  password written **only** to `<data_dir>/initial-admin-password` (0600): never in the systemd journal, in
  `/var/log/homeostat/`, or in the output of the .deb package.
* **Mandatory change** (`users.must_change_password`) for: the initial account, an account created or a
  password set by an admin, `reset-password`. Until it is done, the API only answers on `/auth/me`,
  `/auth/logout` and `/me/password` (403 otherwise); the UI imposes the form.
  The `initial-admin-password` file is deleted on change.
* Reset: `homeostat-server reset-password [user] [--password …]`.

### 11.1 bis Two-factor authentication (TOTP)

Local and LDAP accounts; an OIDC account sets it up with its identity provider. Everyone enables it in
**My account**: password, QR code (any TOTP app, RFC 6238: SHA-1, 6 digits, 30 s), first code, then
**10 recovery codes** shown only once.

* 160-bit secret, encrypted in the database (ChaCha20-Poly1305, key outside the database); 80-bit recovery
  codes, single use, only their hash is kept.
* A code that has been accepted is **never accepted twice**. Clock difference tolerated: 30 s.
* After the password, the second step has **5 minutes and 5 attempts**; its failures also count towards the
  account's brute-force protection.
* Disabling it requires the password **and** a code.
* **Mandatory** (Settings, admin): optional, accounts that can make changes, or everyone. An account concerned
  can do nothing other than enable it.
* Lost phone: recovery code; otherwise *Users → Edit → Remove two-factor authentication*;
  otherwise, on the server, `homeostat-server reset-mfa <user>`.

### 11.2 LDAP / Active Directory

Order at sign-in: if the username matches a **local** account, only the local password is tested;
otherwise, LDAP:

1. bind with the service account (`bind_dn` / `bind_password`);
2. `user_filter` search (`{username}` escaped per RFC 4515) under `user_base_dn` — exactly 1 result;
3. **bind with the DN found and the password entered** (empty password refused: avoids an anonymous bind);
4. role = first group found among `admin_groups` > `operator_groups` > `viewer_groups`
   (compared on the full DN **or** the CN), otherwise `default_role` (`none` = refused).

The account is created/updated in the database (`source = ldap`); the role is **recomputed at every
sign-in**, Homeostat user groups are kept. LDAPS (`ldaps://`) or StartTLS (`starttls = true`) recommended.

```toml
[auth.ldap]
enabled = true
url = "ldaps://dc01.corp.lan:636"
bind_dn = "CN=svc-homeostat,OU=Services,DC=corp,DC=lan"
bind_password = "…"
user_base_dn = "OU=Users,DC=corp,DC=lan"
user_filter = "(&(objectClass=user)(sAMAccountName={username}))"
admin_groups = ["GG-Homeostat-Admins"]
operator_groups = ["GG-Homeostat-Operators"]
default_role = "none"
```

### 11.3 OIDC

*Authorization code* flow + **PKCE S256** + `state` + `nonce`.

1. `/auth/oidc/login` → `.well-known/openid-configuration` discovery, redirection to the IdP;
2. `/auth/oidc/callback` → exchange of the code at the *token endpoint* (client secret), check of the
   `id_token`'s `iss`, `aud`, `nonce`, `exp` (received directly from the token endpoint over TLS:
   OIDC Core §3.1.3.7); completed with `userinfo` if claims are missing;
3. username = `username_claim` (otherwise `email`, otherwise `sub`), groups = `groups_claim`,
   role mapping identical to LDAP.

Redirect URL to declare at the IdP: `https://<server>:7272/auth/oidc/callback`
(or `redirect_url`). Authentik example: "OAuth2/OpenID Provider" application, *confidential* type,
`groups` scope mapped.

---

## 12. Logging and audit

| Source | Destination | Retention |
|---|---|---|
| Server | stdout (journald / `docker logs`) **and** `log.dir/homeostat-server.YYYY-MM-DD.log` | `retention_days` (30) files |
| Debian agent | journald + `/var/log/homeostat-agent/` | 14 files |
| Windows agent | `C:\ProgramData\Homeostat\logs\` | 14 files |
| Job output | `jobs.output` table (visible in the UI) | `history_days` (180) |
| Audit (who did what) | `audit_log` table (UI → Logs) + server log | `history_days` |

* Level: `log.level` (`info` by default) or the `HOMEOSTAT_LOG` variable (`tracing` filter,
  e.g. `debug`, `homeostat_server=debug,info`).
* `log.json = true` produces JSON (Loki, ELK, Graylog).
* Audited events: sign-ins (successful/failed, method, IP), creation/change/deletion of hosts, groups,
  policies, users, enrolments, manual jobs, automatic/scheduled triggers, patch results, settings,
  two-factor authentication, backups and restores, integrations, command-line resets.

---

## 13. Data model (SQLite)

File `<data_dir>/homeostat.db` (WAL mode, foreign keys on). Embedded migrations
(`crates/server/migrations/`) applied automatically at startup.

SQLite only accepts one write at a time. Every transaction goes through `db::write` (`BEGIN IMMEDIATE`), which takes the
lock from the start and waits its turn for up to 15 s: an ordinary transaction that reads before writing would be refused
at once (`database is locked`). `clippy.toml` forbids `begin()`. Beyond 15 s, the server answers 503 and the agent
(≥ 0.3.12) sends its inventory again after about 3, 10 then 30 s.

| Table | Content |
|---|---|
| `users` | accounts (local/ldap/oidc), argon2 hash, role, deactivation, mandatory password change, two-factor secret (encrypted) and last code accepted |
| `recovery_codes` | hashes of the remaining recovery codes |
| `user_groups`, `user_group_members`, `user_group_hosts` | user groups: rights per section, members, host groups concerned |
| `sessions` | token hash, CSRF, expiry |
| `oidc_states` | transient state/nonce/verifier (15 min) |
| `groups` | host groups, with their colour |
| `hosts` | id (UUID = certificate CN), name, declared OS, group, status, enrolment token (hash), certificate fingerprint, system information, last contact, last scheduled slot, update refresh error (and since when), disk space (`disks`, JSON), processor and memory (`hardware`, JSON), end of maintenance (`maintenance_until`), alerts already sent (`disk_low_notified`, `offline_notified`), address through which the agent reaches the server (`via`), ignored services (`ignored_units`), repositories (`repos`, JSON), physical disks (`smart`, JSON), scripts accepted (`hooks`) |
| `packages` | installed inventory (replaced at each inventory), `user_name` = account for a per-user Windows application, GitHub page (`homepage`) and apt repository (`origin`) |
| `updates` | available updates (replaced at each inventory), APT/winget origin, WU category, `banned` = reason or NULL, `held` = held by `apt-mark hold`, repository (`repo`), source package, vulnerabilities fixed (`cves`, JSON) |
| `containers` | containers read: image, Compose project and service, state, `banned`, `rejected` = rejected version |
| `contacts` | notifications (Settings): channel and settings (secrets included), events, last delivery, last error |
| `integrations` | per service: enabled, encrypted token, last contact, last error, requested wait |
| `github_projects` | followed projects: packages, latest version, ETag, next check, ignored version, announced version |
| `homeostat_release` | latest published version of Homeostat, last attempt and reason for a failure (one row) |
| `portainers` | address, encrypted key, accepted fingerprint, host and environment, last contact, last error |
| `portainer_stacks`, `portainer_images` | stacks: state, reason for not touching it, automatic, order; latest fingerprint of each image in its registry |
| `hooks` | scripts and checks (`scope` = group/host, `scope_id`) |
| `cves` | downloaded vulnerability lists: system, package or KB, fixed version, score, exploited |
| `host_bans` | bans per host: pattern, note, author, date |
| `policies` | policies (`scope` = global/group/host, `scope_id`), including `blocked` (banned categories) and `autoremove` |
| `jobs` | queue + history: type (`scan`, `upgrade`, `containers`, `reboot`, `repair`, `agent`, `check`, `disk_tools`), JSON parameters, trigger, status, timestamps, `not_after` deadline, output, error, updates applied, packages removed, timestamped steps (`steps`); for Portainer, progress of the redeployment |
| `alerts` | open and resolved alerts: host, type, severity, message, job, dates, who resolved them |
| `fleet_daily` | one reading per day: hosts, pending updates, including security (dashboard chart) |
| `audit_log` | audit trail |
| `settings` | key/value: Zabbix and Homepage tokens (hashes), weekly summary, mandatory two-factor authentication, fallback addresses, backup settings and state (password: only the derived key, encrypted) |

---

## 14. Server configuration

TOML file (`/etc/homeostat/server.toml`, full commented example:
`packaging/server.toml.example`, or `homeostat-server sample-config`).

Priority: **default values < file < environment variables**
`HOMEOSTAT_<SECTION>__<KEY>` (double `_`), e.g.:

```bash
HOMEOSTAT_SERVER__PUBLIC_HOST=patch.corp.lan
HOMEOSTAT_WEB__TLS=off
HOMEOSTAT_AUTH__LDAP__ENABLED=true
HOMEOSTAT_SERVER__EXTRA_SANS='["10.0.0.5","patch"]'
```

Important keys:

| Key | Default | Note |
|---|---|---|
| `server.web_listen` | `0.0.0.0:7272` | |
| `server.agent_listen` | `0.0.0.0:7171` | |
| `server.public_host` | hostname (FQDN filled in by the `.deb`) | **Name/IP used by the agents**: must be resolvable/reachable from them |
| `server.extra_sans` | `[]` | Other names/IPs of the 7171 certificate |
| `server.public_agent_port` | `7171` | If NAT/redirection |
| `server.public_url` | derived | Useful behind a reverse proxy and for OIDC |
| `server.data_dir` | `/var/lib/homeostat` | DB + PKI |
| `server.downloads_dir` | `/usr/share/homeostat/agents` | Agents distributed |
| `web.tls` | `self-signed` | `files` (+ `cert_file`/`key_file`) or `off` |
| `agents.enroll_token_hours` | 24 | |
| `agents.offline_after_secs` | 180 | |
| `agents.job_timeout_minutes` | 240 | |
| `agents.retry_after_failure_minutes` | 60 | automatic mode |
| `agents.disk_min_free_mb` | 1024 | Debian: alert threshold for `/` and `/var` |
| `agents.boot_min_free_mb` | 200 | Debian: alert threshold for `/boot` (one kernel ≈ 70 MB) |
| `agents.windows_min_free_mb` | 10240 | Windows: threshold per volume |
| `agents.reboot_timeout_minutes` | 15 | time allowed to come back after a reboot before an alert |
| `log.*` | see §12 | |
| `notify.webhook_url` | empty | events: `job.success`, `job.failed`, `host.offline`, `host.online`, `host.disk_low`, `host.reboot_timeout`, `host.reboot_failed_units`, `host.rebooted`, `host.docker_missing`, `host.disk_failing`, `host.support` |
| `notify.on_failure` / `notify.on_success` | yes / no | patches, system and containers |
| `notify.on_host_events` | yes | offline, back online, disk almost full, reboot, Docker not found |
| `integrations.github_api` | `https://api.github.com` | only change it to go through a relay |
| `integrations.osv_url`, `integrations.kev_url`, `integrations.msrc_url` | public addresses | vulnerability lists; only change them to go through a relay |
| `notify.telegram_api` | `https://api.telegram.org` | only change it for a self-hosted Bot API server |

Server command line:

```
homeostat-server [--config FILE] run                 # default
homeostat-server info                                # agent URL, CA fingerprint, pinning
homeostat-server reset-password [admin] [--password X]
homeostat-server reset-mfa [admin]                   # lost phone
homeostat-server backup [-o FOLDER]                  # encrypted backup, while running
homeostat-server restore FILE.hbk                    # applied at the next start
homeostat-server sample-config > server.toml
homeostat-server healthcheck                         # used by Docker
```

---

## 15. Deployment: native Debian package

```bash
sudo apt install ./homeostat-server_<version>-1_amd64.deb
```

The `postinst`:

1. creates the `homeostat` system user;
2. creates `/var/lib/homeostat` and `/var/log/homeostat` (0750);
3. creates `/etc/homeostat/server.toml` if it does not exist and sets `public_host` in it to the machine's
   **FQDN**. The file does not belong to dpkg: an update never replaces it and asks no question;
4. enables and starts `homeostat-server.service` (hardened systemd: `ProtectSystem=strict`,
   `NoNewPrivileges`, etc.);
5. prints the URL and the **file** in which to read the initial admin password (never the password itself: apt
   keeps this output in its logs).

The server package **includes the agents** (`/usr/share/homeostat/agents/`: `.deb` and Linux binary for amd64
and arm64, Windows `.exe`, `install-agent.ps1`): the "Add a host" commands work without Internet access.

Uninstalling: `apt remove homeostat-server` (data kept); `apt purge` deletes configuration, data, logs and
user.

---

## 16. Deployment: Docker

```bash
# Edit HOMEOSTAT_SERVER__PUBLIC_HOST in docker-compose.yml
docker compose up -d --build
docker compose exec homeostat cat /data/initial-admin-password
```

* Multi-stage image: build (server, Linux amd64 and arm64 agents, Windows agent, `.deb`) then
  `debian:trixie-slim` runtime, non-root user `homeostat` (uid 7272).
* `/data` volume: database, PKI, logs (`/data/logs`). **To be backed up** (§ 19).
* Published ports: `7272` (UI) and `7171` (agents).
* Built-in `HEALTHCHECK` (`homeostat-server healthcheck`).
* Advanced configuration: mount a read-only `server.toml` on `/etc/homeostat/server.toml` or use the
  `HOMEOSTAT_*` variables.
* Hardened container in `docker-compose.yml`: `no-new-privileges`, **all Linux capabilities dropped**
  (`cap_drop: ALL`, ports > 1024), **read-only file system** apart from `/data` and a `/tmp` `tmpfs`,
  `pids_limit`.
* Behind a TLS reverse proxy (Traefik, Caddy, Nginx): `HOMEOSTAT_WEB__TLS=off`,
  `HOMEOSTAT_SERVER__PUBLIC_URL=https://patch.corp.lan`, `HOMEOSTAT_WEB__SECURE_COOKIES=true`
  and the proxy's IP in `HOMEOSTAT_WEB__TRUSTED_PROXIES='["172.18.0.0/16"]'`. **Port 7171 must not be
  terminated by the proxy** (end-to-end mTLS): publish it directly or as TCP passthrough.

---

## 17. Installing agents

### 17.1 From the interface (recommended)

**Hosts → Add a host** → name, **Debian** or **Windows**, group → copy the command.

* Debian: run as root/sudo. The script installs the `.deb` (or the binary alone as a fallback), enrols and
  starts `homeostat-agent`. Prerequisite: `curl`. The architecture is detected (amd64 or arm64); if the server
  does not have the matching agent, the script says so and installs nothing.
* Raspberry Pi: **64-bit** system (`dpkg --print-architecture` → `arm64`). On 32-bit (`armhf`), no agent.
* Windows: paste into **Windows PowerShell 5.1 as administrator**. Installs into
  `C:\Program Files\Homeostat`, locks down `C:\ProgramData\Homeostat`, enrols, creates and starts the
  `HomeostatAgent` service.

### 17.2 Manual / mass deployment

Take the package from the GitHub Release. On the server, `/downloads/*` only answers an enrolled agent, a
signed-in administrator (**Settings** page), or while a host is waiting for its agent (after **Add** or
**Re-enrol**).

```bash
# Debian
apt install ./homeostat-agent_<version>-1_amd64.deb     # or _arm64.deb
homeostat-agent enroll --server https://patch.corp.lan:7171 --token <TOKEN> --ca-fingerprint sha256:<…>
systemctl enable --now homeostat-agent
```

```powershell
# Windows (admin) — offline with a local exe
. .\install-agent.ps1
Install-HomeostatAgent -Server https://patch.corp.lan:7171 -Token <TOKEN> -CaFingerprint sha256:<…> -ExePath .\homeostat-agent-windows-amd64.exe
```

Ansible/GPO: create the hosts through the API (`POST /api/hosts`), get `enroll.token`, then run `enroll` on
each machine.

### 17.3 Re-enrolling / uninstalling

* Re-enrol: host page → *Re-enrol* → run the command again (the `--force` option is included).
* Uninstall: Debian `apt purge homeostat-agent`; Windows `Uninstall-HomeostatAgent`
  (after `. .\install-agent.ps1`) or `homeostat-agent.exe service uninstall`.
  Then delete the host in the UI (revocation).

---

## 18. Build, CI and releases

Prerequisites: `rustup`, `mingw-w64`, `gcc-aarch64-linux-gnu`, `libc6-dev-arm64-cross`, `cargo install cargo-deb`. The Rust version is **pinned** by
`rust-toolchain.toml` (`rustup` installs it by itself, Windows and arm64 targets included) and repeated in the
`Dockerfile`; CI rejects two different versions. It only changes through a commit: 0.3.6, built with a Rust 1.101.0
that came out between two Releases, produced a Windows agent that crashes on startup.

```bash
cargo test --workspace                     # unit tests (apt/winget parsers, slots, roles…)
sudo -E cargo test -p homeostat-agent -- --ignored systemd_   # real test under systemd (root, changes dpkg)
cargo run -p homeostat-server -- --config dev.toml run
cargo build -p homeostat-agent --target x86_64-pc-windows-gnu
bash packaging/build-release.sh            # → dist/*.deb, dist/agents/*, SHA256SUMS
```

The Release and the Docker image are built on **Debian 12**: an agent linked to a newer glibc does not start on
Debian 12. `build-agents.sh` rejects an agent that needs more than glibc 2.36.

GitHub Actions:

* **ci.yml** (push/PR): tests, clippy `-D warnings` (Linux and Windows target), syntax check of the scripts, and a
  **real test under systemd** (Ubuntu runner, root): a patch started in its unit, "agent" process killed in the middle
  of a postinst, resumption → package installed, full output, real exit code (success then postinst failure).
  **Real test on Windows** (`windows-latest`, `packaging/tests/agent-windows.ps1`): local server, installation command
  from the interface, update from a published version, and four provoked failures (unreadable exe, exe that crashes,
  service that does not start, refused token) after which the old agent must be running. This script installs and
  uninstalls the service: disposable machine only.
  **Real test on Linux** (`packaging/tests/agent-linux.sh`, amd64 and **arm64** runners with systemd): server without an
  agent for the architecture, installation command from the interface, inventory, scan, patch, service restart,
  reinstallation, binary alone. Disposable machine only, here too.
* **docker.yml** (when the Dockerfile or the agents change): builds the image, without publishing it, and checks that the
  server starts with all the agents.
* **release.yml**: after a green CI on `main`, if the version in `Cargo.toml` has no tag yet (or on a `v*` tag pushed by
  hand): `build-release.sh`, then the resulting exe is run on Windows and the Linux agents are installed on Debian 12 and
  13, on amd64 and arm64, and only then the `v<version>` tag and publication of a **GitHub Release** (debs, Windows exe,
  Linux binary, `install-agent.ps1`, SHA-256 sums). **No image is published to a registry**: the Docker image is built
  locally (`docker compose up -d --build`, tag `homeostat:local`).

Publishing a version:

Increase `workspace.package.version` in `Cargo.toml` (and `Cargo.lock`), describe the version in `CHANGELOG.md` and
`CHANGELOG.fr.md` (`## <version>` section, required by CI in both and used in the Release, English then French), push to
`main`: the tag and the Release are created automatically once CI is green. Only the latest commit of `main` is
published. During a publication, do not push anything that touches `.github/workflows`: GitHub would refuse the tag. A `v*` tag pushed by hand also works. Tags created by the workflow (`GITHUB_TOKEN` token) do not start other
workflows: the build takes place in the same workflow. Correcting an old section of one of these two files also updates
the description of the corresponding Release.

---

## 19. Operations: backup, updating, troubleshooting

### Backup

**Settings → Configuration backup** (admin): password, time, folder, number of files kept (14 by default). A
`homeostat-<server>-<date>.hbk` file contains the database, the whole PKI and `server.toml`: enough to rebuild the server
**without re-enrolling a single agent**.

* **Encrypted and authenticated**: argon2id key (64 MiB, 3 passes), ChaCha20-Poly1305. A truncated or modified file is
  refused. **Lost password = unusable backups**: write it down somewhere other than on the server. Changing it does not
  affect files already made.
* **Folder**: `<data_dir>/backups` by default, can be changed. If it is on the same disk as the server, the interface says
  so: prefer a mounted share (NFS, SMB), or download a file from time to time.
  * Debian package: the service can only write to `/mnt`, `/media`, `/srv`, `/backup` and `/var/backups` besides its own
    data, and the folder must belong to `homeostat`. For another location, `systemctl edit homeostat-server` and
    `ReadWritePaths=`.
  * Docker: mount the folder in the container (example in `docker-compose.yml`), owner `7272:7272`.
* **Share not mounted**: a marker file (`.homeostat-dossier-…`) is placed in the chosen folder. If it is missing, the
  backup fails and nothing is written: without it, the backup would go to the server's disk, into the empty mount point.
  Mount the share **before** setting the folder. Disk replaced or folder emptied: save the settings again and confirm.
  * Folder set in 0.3.4, without a marker: taken over if it is on a different disk from the server, or if it contains
    backups of this server. In the latter case, a notification is sent once: 0.3.4 may have written them there because no
    share was mounted.
* Server stopped at the scheduled time: the backup is made when it is back. A failure sends a notification (*Backup
  failed*), with one reminder a day as long as it lasts, and can be seen in `/api/monitoring`.
* Rotation only deletes files of **this** server: several can share a folder.

### Restore

In the interface, *Restore* a file from the list or *Import a backup*: the file is checked, then its content is shown
(date, version, hosts, accounts, hosts to re-enrol) and confirmation is requested. The current configuration is then
**replaced** and the server restarts by itself.

* The replaced state is kept in `<data_dir>/before-restore-<date>/`; delete it once everything has been checked.
* `server.toml` is never replaced. The one from the backup, if different, is placed at `<data_dir>/server.toml.restored`
  (it may contain passwords: delete it after use).
* Sessions closed, jobs running in the backup cancelled. A backup from a **newer** version is refused.
* On a new machine: install the same version or a newer one, use the same address (`public_host`), then import. On the
  command line:

```bash
sudo -u homeostat homeostat-server restore /mnt/nas/homeostat-srv-20270101-010000.hbk
sudo systemctl restart homeostat-server
```

`-u homeostat`: on an NFS share, root generally has no access to the folder (`root_squash`). The same goes for
`sudo -u homeostat homeostat-server backup`.

### Updating the server

`apt install ./homeostat-server_<new>.deb` (automatic migrations, service restarted) or
`git pull && docker compose up -d --build` (image rebuilt locally, `/data` volume kept).

Only when moving to 0.3.0, dpkg asks a question about `server.toml`, or stops without a terminal (`end of file on
stdin at conffile prompt`). Go straight to 0.3.1 or later: it also completes an update that got stuck, and keeps the
file in place.

### Updating the agents

From a 0.3.10 agent onwards: "Update agent" on the host's page, or in the selection of the Hosts page (§ 7.5).
Before that, or if the agent no longer answers:

* **Debian**: install the new agent **on its own**, before patching:
  `apt install ./homeostat-agent_<version>_amd64.deb` (or `dpkg -i`). The service restarts; a running job is
  resumed.
  > **0.1.0 → 0.1.1 and later: do not let a patch update the agent.** During that patch, the old 0.1.0 code
  > (`systemd-run --pipe`) is driving dpkg: the agent's postinst restarts the service, the pipe closes and dpkg
  > is killed in the middle of configuration (machine to be repaired). Install 0.1.1 first with `apt install` /
  > `dpkg -i`, then patch.
* **Windows**: run a new installation command (*Re-enrol*, or `install-agent.ps1`); the configuration and the
  certificate are kept. The new exe is first tried (`--version`) alongside the old one, without stopping the
  service. If the rest fails (expired token, service that does not start…), the old exe is put back and its
  service restarted.
* **0.2.0**: the server / agent order does not matter. Only the live log needs 0.2.0 agents.
* **0.3.0**: the order does not matter either. Containers need 0.3.0 agents; on an older agent, the tab says so and
  nothing is sent.
* **0.3.1**: the container, apt and Windows Update fixes are in the agent, update it too.
* **0.3.2**: a lost job is only detected with a 0.3.2 server and a 0.3.2 agent.
* **0.3.4**: the fallback address (IP) needs a 0.3.4 agent.
* **0.3.5** to 0.3.9: nothing to do on 0.3.4 agents, unless stated in `CHANGELOG.md`.
* **0.3.10**: update the agents, by hand one last time.
* **0.3.11**, **0.3.12**: nothing to do on 0.3.10 agents.
* **0.3.13**: processor and memory need a 0.3.13 agent.
* **0.3.14**: repositories, Debian vulnerabilities, scripts, checks and disk health need a 0.3.14 agent. The server downloads
  the vulnerability lists by default (no longer since 0.3.15).
* **0.3.15**: LXC container reboots, `smartmontools` and virtual disks need a 0.3.15 agent. Turn vulnerabilities (CVE)
  back on if you used them.

### Troubleshooting

The agent and the server write their logs in French: messages found there are quoted as they are, with their meaning.

| Symptom | Likely cause / action |
|---|---|
| Agent `empreinte de la CA inattendue` (unexpected CA fingerprint) | Wrong server, intercepting TLS proxy, or CA regenerated: check `homeostat-server info` |
| Agent `403 agent inconnu ou révoqué` (unknown or revoked agent) | Host deleted or re-enrolled elsewhere: *Re-enrol* and run the command again |
| Agent "enrolment token expired/invalid" | Token already used or > 24 h old (`enroll_token_hours`): *Re-enrol* to generate a new one |
| `curl: (22) … 404`, or `(404)` on Windows, during installation | No host is waiting for an agent: the token has expired or has already been used (§ 5.2). *Re-enrol*, then the new command |
| `curl: (90) SSL: public key does not match pinned public key` | The command comes from another server, or `server.key` has changed: generate the command again in the UI |
| Host "Offline" | `systemctl status homeostat-agent` / Windows service; firewall on 7171; is `public_host` resolved from the agent? |
| Debian: `apt-get update a échoué` (warning, "has failed") | Repository unreachable/GPG key: see the job log, `apt-get update` by hand |
| Debian: dpkg lock or `/var/lib/apt/lists/lock` | `unattended-upgrades` or another apt running: the agent waits up to 10 min |
| "already enrolled" | Installation command run again. Same machine: nothing is changed, the installation continues (code 0). Another machine: add a host, or *Re-enrol* |
| "Reboot not confirmed" | Machine stuck at boot (hypervisor console), or reboot cancelled (`shutdown -c`) |
| Broken accents during Windows installation (`Ã©`) | Command generated before 0.1.2: `DownloadString` decoded the script as ANSI. Generate the command again in the UI (it forces UTF-8: `$wc.Encoding=[Text.Encoding]::UTF8`) |
| Scheduled patch stuck as "sent" for ~10 min after a cut (server < 0.1.2) | Old wait of the host left open on the server: fixed in 0.1.2 (only one wait per host) |
| Windows: "winget not found" | App Installer missing (Server ≤ 2019, LTSC images); WU keeps working |
| Windows: WUA error `0x8024402C` / `0x80072EE2` | Access to Windows Update/WSUS (proxy, GPO) |
| Scheduled patch not triggered | Check the time zone, the days, the 59 min window, and that the host is `active` |
| Container "Not checked" | Registry unreachable, request limit reached or private image: `sudo docker login <registry>` on the machine |
| Installation: "no agent for … on this server" | Server older than arm64 support: update it. `armhf`: 32-bit system, not supported |
| Version "not verified" next to the logo | Click it: the reason is shown. Most often, the server cannot reach `api.github.com` over HTTPS |
| Failed scan with `HTTP 500: erreur interne (base de données)` (internal error, database), `database is locked` in the log | Scans of several hosts arriving together (server < 0.3.12): run the scan again, update the server |
| GitHub integration: "unreachable" | The server must reach `api.github.com` over HTTPS |
| Zabbix: `401` on `homeostat.status` | Token replaced or revoked: put the new one in `{$HOMEOSTAT.TOKEN}` |
| Lost admin password | `homeostat-server reset-password admin` |
| Two-factor code always refused | Server or phone clock off by more than 30 s (`timedatectl`). Lost phone: recovery code, or `homeostat-server reset-mfa admin` |
| Backup: `Read-only file system` | Folder outside those open to the service, or Docker volume not mounted: see *Backup* |
| Backup: "access denied", `Permission denied` | `chown homeostat:homeostat <folder>` (Docker: `7272:7272`). On the command line on an NFS share: `sudo -u homeostat homeostat-server …` |
| Backup: "share not mounted, or emptied folder" | Mount the share (`findmnt -T <folder>`). Disk replaced: save the settings again |
| Backup: "this is not the folder already in use" | A share is mounted, but it is not the previous one, or it has been emptied. If it is the right one: save the settings again |
| 0.3.4: the service no longer starts, `restauration de la sauvegarde … Permission denied` (restoring the backup) | Leftover of a refused `restore`: `sudo rm -rf /var/lib/homeostat/restore`, then restart the service. Fixed in 0.3.5 |
| Host reached by IP instead of name | The name does not resolve from that machine; the agent goes back to it by itself when it answers |

Agent diagnosis without the server: `homeostat-agent inventory --refresh` (full JSON),
`homeostat-agent status`, `homeostat-agent check` (does the server answer this agent?),
`HOMEOSTAT_LOG=debug homeostat-agent run`.

---

## 20. Known limits and roadmap

Current limits:

* The brute-force lockout is **in memory**: reset when the server restarts.
* Two-factor authentication by app only (no FIDO2/WebAuthn security key).
* The internal CA has no automatic rotation (valid for 20 years); revocation is still done by deleting the
  host (no CRL/OCSP, unnecessary with the fingerprint allow list).
* Linux agents for **amd64** and **arm64** only (no 32-bit Raspberry Pi), Windows agent and server for amd64.
* Agent updates on request only, never automatic.
* Vulnerabilities: updates from winget and from repositories other than Debian carry none.
* No maintenance window with an end time, and no rollout in waves (canary).
* Containers: Docker Compose on Debian only (no Swarm, Podman, or Docker Desktop on Windows).
* Portainer: Docker Compose stacks deployed from Git only.
* LDAP/OIDC configured by file (not yet from the UI).
* No PDF report and no Prometheus metrics. The CSV export covers the list of hosts.

Suggested developments (by priority):

1. **Automatic agent updates**, once on-request updates are proven.
2. Proxmox/VMware **snapshot** before a patch.
3. **Waves / canary**: patch a subgroup first, wait N hours without failure, then the rest.
4. **Maintenance windows** (start/end) and automatic postponement.
5. **Risk score** per host.
6. **CSV/PDF** compliance export, Prometheus **/metrics** endpoint.
7. **Ubuntu** and **RHEL/dnf** support, signed **MSI** package for GPO/Intune.
8. High availability: PostgreSQL as an option.
