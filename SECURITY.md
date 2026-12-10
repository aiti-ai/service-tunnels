# Security Policy

**English** | [简体中文](SECURITY.zh-CN.md)

`service-tunnels` is a security-sensitive tool: it **discovers** and **exposes** local ports to the public internet,
orchestrates an **authentication portal** and **tunnel processes**, and handles user credentials. This document defines
the threat model, the security design (each item maps to an implementation in code), known risks, the vulnerability
reporting process, and the audit plan.

> Status: this project has not yet undergone an independent security audit. The audit plan in §5 will be completed
> before public promotion.

---

## 1. Threat Model

The tool exposes attack surface on three boundaries; the security design addresses each of them:

### Boundary A: local proxy (reachable from the LAN)
- Attacker: any process or user on the same LAN / on this machine
- Attack surface: built-in reverse proxy (proxy, port 4180 by default), nginx gateway
- Key defenses: **the discovery cache is the allowlist** (ports that were never discovered are never proxied),
  **D4 no forwarding by default** (virtual hosts not explicitly enrolled always get 403), suffix allowlist

### Boundary B: tunnel exposure (publicly reachable)
- Attacker: any user on the public internet (random tunnel domains can be scanned/guessed)
- Attack surface: tunnel processes (ngrok/cloudflared/localtunnel/…) → local gateway
- Key defenses: **authentication always lives on the local port side**; tunnels are pure pass-through transports;
  `--auth` is required by default; fail-closed auth decisions; targets restricted to 127.0.0.1

### Boundary C: auth portal (credential handling)
- Attacker: public users attempting to log in, credential guessing, session hijacking
- Attack surface: portal login page (forward-auth), Authelia, session cookies
- Key defenses: scrypt password hashing, HMAC-signed sessions, rate limiting against brute force, 2FA,
  credentials stored only in 0600 directories

### Boundary D: admin panel (`ui`, local by default)
- Attacker: any local process, a DNS-rebinding page, anyone reaching the port if it was bound beyond loopback
- Attack surface: the panel's HTTP API — it can create users, change passwords, read bearer tokens and
  start/stop exposures
- Key defenses: **a forward-auth session is required by default** (built-in portal as an auth-only
  service; unauthenticated pages 302 to its login page, `/api/*` answers 401 JSON, an unreachable
  provider fails closed), the Host allowlist runs before the auth gate, a per-session CSRF token on
  every POST, and the Host allowlist is independent of the bind address (`--listen`, loopback default)

---

## 2. Security Posture

Every item below is **implemented in code**, not just declared in this document. Parentheses point to the source
location (see the §6 appendix).

### 2.1 Secure by default

| # | Design | Implementation |
|---|---|---|
| 1 | **D4 no forwarding by default**: the proxy forwards nothing unless a virtual host is explicitly enrolled (`expose --mode proxy/both` registers a binding); anything not enrolled gets 403 | `src/proxy.ts` `resolveServiceHost` |
| 2 | **Proxy/tunnel targets default to loopback** (`127.0.0.1`, or `::1` when the app only binds IPv6; per-binding overrides exist for embedders), and the target authority is locked by `proxyTarget` so the request path cannot override it. The original Host header is forwarded to the app | `src/proxy.ts` `proxyTarget` |
| 3 | **The discovery cache is the allowlist** for the low-level transport (`st.proxy.create`): a proxied port must be present in the caller's process-tree discovery cache (5s TTL), so a remote attacker cannot use the proxy as a pivot to reach unexposed services such as Redis/MySQL on the same host. The documented D4 transport (`st.proxy.start` + `expose`, and the embedder API `st.proxy.enroll`) is gated by **explicit enrollment** instead: enrollment is an in-process, trusted-embedder action (containers publish ports through a root-owned `docker-proxy`, so a listener-owner check must not gate it), and un-enrolled ports get 403 | `src/discovery.ts` `src/proxy-manager.ts` |
| 4 | **Public exposure requires auth by default**: `expose --auth auto` is on by default (the provider is authelia/portal depending on the platform) | `src/expose.ts` |
| 5 | **Fail-closed auth decisions**: a forward-auth probe timeout (3s), connection failure, or unexpected status code always denies — never allows. The same rule covers host aliases (the "sts is only the auth layer" mode): an alias whose target binding has **no auth backend** (exposed with `--auth none`) is refused with 403 instead of becoming an anonymous open proxy, and a malformed `Origin` on the admin panel is rejected rather than thrown | `src/proxy.ts` `checkForwardAuthReq` `resolveServiceHost`; `src/ui.ts` |

### 2.2 Input and injection protection

| # | Design | Implementation |
|---|---|---|
| 6 | **SSRF protection**: the proxy target URL locks the `http://127.0.0.1:<port>` authority explicitly and appends the path verbatim — authority-override attacks such as `//evil.com` or `//127.0.0.1:9999` are ineffective | `src/proxy.ts` `proxyTarget` |
| 7 | **DNS rebinding protection**: the virtual-host suffix regex is the host allowlist — `.st.localhost` is loopback-only; remote suffixes must be configured explicitly | `src/proxy.ts` `serviceHostRegex` |
| 8 | **Prototype pollution protection**: schema-driven parameter expansion rejects `__proto__`/`constructor`/`prototype` keys | `src/expose.ts` `unflattenParams` |
| 9 | **Port validity**: virtual-host ports must be 2-5 digits within the valid 10–65535 range | `src/proxy.ts` `parseServiceHost` |
| 10 | **Tunnel parameter validation**: every user input is validated fail-closed at both entry points — `TunnelManager.start()` (library boundary) and the daemon RPCs `tunnel.add`/`expose` (IPC boundary). ssh host/user starting with `-` (option injection → local RCE) is rejected; control characters in token/server/domain (frpc INI injection) are rejected; tunnel names containing path separators (path traversal) are rejected; ports must be 1–65535 (helper port 0 = auto-allow for expose); NUL bytes in args/env are rejected; baseDomain must match a host[:port] regex. All built-in tunnels use `spawn` without a shell, and tokens travel only via env/a single argv, so shell injection is impossible. For custom command tunnels (`SERVICE_TUNNELS_TUNNEL_COMMAND_*`, env registration is opt-in), **template parameters (interpolated into the shell command) are scanned for control characters in every field** and **POSIX single-quote escaped** (`resolveCustomCommand`: placeholder values have `'`→`'\''` and are only ever literals — `;`/`|`/`$`/backticks/spaces and other metacharacters are all inert and cannot rewrite the command structure) | `src/validation.ts` `src/tunnels-custom.ts` |
| 11 | **Explicit opt-in for the `command` type**: the only tunnel type using `shell: true` is marked `dangerous` and requires an explicit `dangerous: true` over the daemon RPC (both CLI and UI confirm with the user first) | `src/daemon-server.ts` `tunnel.add` |
| 12 | **Admin panel hardening**: the panel requires a **forward-auth session by default** — the built-in portal runs as an auth-only service and every request is probed against it; unauthenticated pages 302 to `<basePath>/login?next=…`, `/api/*` returns 401 JSON (a fetch never receives login HTML), provider-owned paths (login/2FA/logout) are piped to it, and an unreachable provider or a policy denial **fails closed** (403/503, never an open panel); a non-portal `--auth` is refused instead of silently opening. Layered on top: a Host allowlist for **every** method (GET included, so DNS-rebinding pages cannot read `/api/config`) that runs **before** the auth gate (a foreign Host never reaches the login flow), an Origin check that **fails closed on malformed values** (a `Origin: null` used to throw and kill the panel) plus a random CSRF token (`timingSafeEqual`) on every POST, with hop-by-hop headers (`connection`/`upgrade`/`transfer-encoding`…) stripped before any provider hand-off, no CORS headers ever, JSON bodies capped at 1MB. The Host allowlist and the bind address are **independent switches** (`--listen`, default `127.0.0.1`), so allowlisting an external Host (a proxy/tunnel forwarding to loopback) never widens the listener; `--auth none` is the explicit opt-out | `src/ui.ts` `src/proxy.ts` `checkForwardAuthReq` |
| 13 | **Windows IPC authentication**: the TCP IPC requires a per-instance random secret header (stored in 0600 state.json); the POSIX unix socket is 0600 | `src/daemon-server.ts` `src/daemon.ts` |
| 14 | **Auth provider parameter validation** (the same config-file injection surface as tunnels): a shared username character-set gate (`validateUserName` — the root fix for YAML keys / htpasswd lines / TOTP export filenames; enforced in the authelia/basic/portal UserManagers and at the daemon IPC entry point); oauth2-proxy OIDC parameters (issuerUrl must be an http(s) URL; clientId/secret reject control characters) are **escaped** before being written to TOML (TOML injection is the same class as frpc INI); authelia users_database.yml values are YAML-escaped; `autheliaReloadCmd` (a shell command) cannot be passed over IPC (library/config only) | `src/validation.ts` `src/providers/oauth2-proxy.ts` `src/authelia.ts` `src/providers/basic.ts` `src/providers/portal.ts` `src/daemon-server.ts` |

### 2.3 Credentials and sessions (auth portal)

| # | Design | Implementation |
|---|---|---|
| 15 | **Password hashing**: scrypt (`node:crypto`, random 16B salt, 64B key) | `src/providers/portal.ts` |
| 16 | **Session cookie**: base64url(expiry.name) + HMAC-SHA256 signature, verified with `timingSafeEqual`, HttpOnly + SameSite=Strict | `src/providers/portal.ts` |
| 17 | **Login brute-force protection**: per-account sliding window (5 failures / 5 min → 15 min ban, exponential escalation) + persistence; the per-IP dimension is used only when the client IP is attributable (`trustProxy`) — unattributable loopback peers are never keyed as an IP, preventing a global login lockout. Login/2FA/enroll request bodies are capped at 64KB | `src/providers/portal.ts` |
| 18 | **Transport encryption**: login passwords are RSA-OAEP encrypted in the frontend; plaintext never leaves the browser | `src/providers/portal.ts` |
| 19 | **2FA**: TOTP (RFC 6238) can be enabled; a pending-activation mechanism prevents the API from silently replacing a user's 2FA | `src/providers/portal.ts` |
| 20 | **Remember me (trusted device)**: enables a 365d session TTL (configurable); the 2FA re-verification period is TTL/7 (minimum 1 day) — after it expires the user goes straight to the 2FA step without a password; weak 1FA sessions are never extended | `src/providers/portal.ts` |
| 21 | **Face 2FA (P1)**: the client extracts a 128-d vector (raw frames never leave the device); uploads use **hybrid encryption** (one-time AES-256-GCM payload + RSA-OAEP wrapped key); challenge nonces are single-use; blink assertion (client-side evidence; residual v1 risk in §3.7); stricter lockout (3 attempts/15min); template first-verification gate + linkage to user deletion; asset SHA-256 verification and static-route allowlisting | `src/providers/portal.ts` |
| 22 | **Voice 2FA (P2)**: browser-side MFCC 78-d extraction (pure JS, zero dependencies); random digit challenge + single-use nonce; enrollment quality gate (pairwise cosine ≥ 0.85); same strict lockout as face; **two enrollment paths**: an admin HMAC ticket (single-use, 10min) and self-enrollment at login (only for accounts with zero methods — accounts that already have a method must first pass that factor) | `src/providers/portal.ts` |
| 23 | **Service binding**: portal/authelia/redis/nginx all bind to 127.0.0.1 only | `src/providers/portal.ts` etc. |
| 24 | **Credential directory hardening**: config/cache directories are 0600 (recursive harden); keys live only in configDir; **state.json never stores secrets** | `src/config.ts` `hardenDir`; `src/state.ts` |

### 2.4 Process and configuration integrity

| # | Design | Implementation |
|---|---|---|
| 25 | **Pre-write config validation**: a failing `nginx -t` validation throws and rolls back | `src/gateway.ts` |
| 26 | **Dynamic config validation**: Authelia is restarted only after `config validate` passes | `src/authelia.ts` |
| 27 | **Helper process isolation**: framework processes carry the `SERVICE_TUNNELS_ROLE` marker plus an internal port registry — two independent guards keep discovery results from mixing with user services | `src/discovery.ts` `src/internal.ts` |
| 28 | **Orphan process cleanup**: the guardian process cleans up all helper processes and tunnels when the host crashes or is SIGKILLed | `src/guardian.ts` `src/cleanup.ts` |
| 29 | **Atomic downloads**: downloaded tool binaries are renamed atomically so a partial file can never be executed as a working tool | `src/tools.ts` `downloadTo` |

### 2.5 Port ownership

| # | Design | Implementation |
|---|---|---|
| 30 | **Tunnel target port ownership check** at the `expose` boundary (proxy/both/portmap/ipv6): `verifyPortOwner` confirms the listening process belongs to the current user (UID/username comparison); other users' ports require an explicit `--force` override. `st.proxy.enroll()`/`addBinding()` are the explicit embedder API and intentionally skip the check (see #3) | `src/discovery.ts` `verifyPortOwner` |

---

## 3. Known Risks

The following risks **must** be disclosed to users; they cannot be glossed over:

### 3.1 Third-party binary false positives
- **frpc**: has long been flagged as `HackTool/RiskWare` by Kaspersky/360 and others
  (high VirusTotal detection rate) — this is **the result of the frp project itself being abused by malware**,
  unrelated to this package. `expose` prints a risk notice before using frpc. Users must allowlist it themselves or
  switch to ngrok/cloudflared.
- **ngrok**: properly signed, low-to-medium risk; **cloudflared / authelia / nginx**: low risk.
- **Unsigned exes** (e.g. frpc) trigger the SmartScreen "unrecognized app" prompt on Windows.

### 3.2 Behavioral detection
Any "public exposure + reverse tunnel" behavior may be blocked by Windows Defender network protection, corporate
EDR, or gateway anti-tunneling policies — independent of the program name; it is the expected cost of an explicit user
action. This document does not provide ways to bypass corporate policies.

### 3.3 Binary supply chain
- Tool binaries are downloaded from **official sources** (GitHub Releases / equinox / npm registry), falling back to
  Chinese mirrors (Gitee/ghproxy/npmmirror) on failure;
- After downloading, `--version` is run as a basic integrity check;
- **⚠️ Known gap**: the `checksums.sha256` verification claimed in design.md §8.1 is **not implemented yet**.
  There is currently no publisher signature or pinned-hash verification. This is a high-priority item before public
  release (see §5).

### 3.4 Self-hosted infrastructure
- bore / ssh / frpc tunnels depend on a **user-provided server**; its security (authentication, port exposure,
  service hardening) is the user's responsibility — this package hosts no public endpoints;
- `ssh -R` uses `BatchMode=yes` + `StrictHostKeyChecking=accept-new`: host keys are accepted automatically on first
  connection (aimed at self-hosted/test servers); evaluate accordingly for production.

### 3.5 Admin credentials
- The initial admin password is generated randomly and **printed only once** (portal bootstrap); it is not persisted
  to disk. If lost, it must be reset.

### 3.6 Audit status
- **This project has not yet undergone an independent security audit.** Do not deploy it in untrusted multi-tenant
  environments before the audit completes.

### 3.7 Known limits of biometric 2FA (face/voice, P1/P2)
- **Biometrics are not secrets**: the remedy for a leaked template is re-enrollment, not a password change. Templates
  store only feature vectors (templates.json, 0600) and never raw frames/recordings.
- **Liveness assertion is client-side evidence (v1)**: blink detection runs in the browser and the server only trusts
  the payload flag — a targeted attacker holding the victim's vector can forge it (the same threat level as consumer
  "photo unlock"). Mitigations: stricter lockout (3 attempts/15min, escalating), auditing, and positioning biometrics
  as a convenience fallback (TOTP remains the strong option). Server-side liveness re-verification (server-recognition
  mode) is listed as future hardening (docs/biometric-2fa-design.md §11).
- **Voice does not verify spoken content (v1)**: the random digit challenge does not prevent targeted replay of *any*
  recording of the victim's voice (no ASR); it only stops casual replay of a fixed phrase. Mitigations are the same
  (lockout/audit/convenience positioning); vosk-browser content verification is listed as future hardening.
- **Limits of self-enrollment at login**: open only to accounts with zero methods (password + on-the-spot capture
  enrolls successfully) — a password thief can use this to add a factor. This window is accepted (otherwise zero-method
  accounts could not log in to a two_factor host at all); accounts that already have a method must first pass that factor.
- **False acceptance (FAR)**: face defaults to 0.6 (dlib/face-api official recommendation), voice to 0.90 cosine;
  a failure triggers lockout, which bounds the exposure window of a false acceptance.
- **Long "remember me" sessions**: a stolen 365d session yields a longer exploitation window; HttpOnly +
  SameSite=Strict + Secure under https; a session revocation list is listed as future hardening.

### 3.8 Credential handling windows (local)

- **authelia password hashing goes through the upstream CLI** (`authelia crypto hash generate argon2 --password <pw>`): the plaintext is an argv element, so a process of the same user scanning `/proc/<pid>/cmdline` during the hash call can see it (milliseconds; no other-user visibility on Linux). The CLI offers no stdin channel; the generated hash itself is never logged.
- **Local providers reject control characters in passwords** (`validatePassword`): a newline silently truncated the `openssl passwd -stdin` hash and injected extra hash lines into htpasswd, i.e. a different password than the caller supplied could be stored.
- htpasswd / users_database.yml / tokens.json / frpc ini are written 0600 inside the 0700 config/cache trees; frpc's tunnel ini carries the frp token and is now explicitly 0600.

---

## 4. Reporting Vulnerabilities

We take security seriously. Please **do not** report security vulnerabilities through public issues.

### Reporting channels
1. **GitHub Private Security Advisory** (preferred once the public repository is live):
   `https://github.com/<org>/service-tunnels/security/advisories`
2. Fallback: the project maintainer's email (to be added here at public release)

### What to include
Please include: affected version range, vulnerability description, reproduction steps (with a minimal
configuration), impact assessment, and possible mitigations. A PGP key will be provided after the audit completes.

### Response commitments
| Stage | Time limit |
|---|---|
| Acknowledge receipt | within 72 hours |
| Vulnerability assessment (impact/severity) | within 7 days |
| Fix release (critical vulnerabilities) | within 14 days |
| Public disclosure (after the fix ships) | reasonable disclosure period (90-day coordinated disclosure by default) |

Severity ratings follow [CVSS v3.1](https://www.first.org/cvss/).

---

## 5. Audit and Compliance Roadmap

| # | Item | Status |
|---|---|---|
| 1 | Pre-release self-review: credential paths, log redaction, `--force` auditing | In progress |
| 2 | **Implement binary checksums.sha256 verification** (closes the §3.3 gap) | **TODO (high priority)** |
| 3 | Independent security audit within 1-2 months of public release (community/commercial) | Planned |
| 4 | Publish the audit report + update the SECURITY.md status | Planned |
| 5 | Publish the PGP key + contact email | After the audit |

---

## 6. Appendix: Where Security Is Implemented

| Security point | Source location |
|---|---|
| D4 no forwarding / fail-closed auth / SSRF / suffix allowlist | `src/proxy.ts` |
| Discovery allowlist / port ownership check / role exclusion | `src/discovery.ts` |
| Credential directories 0600 | `src/config.ts` (`hardenDir`) |
| state.json without secrets | `src/state.ts` |
| nginx -t pre-validation | `src/gateway.ts` |
| authelia config validate | `src/authelia.ts` |
| portal passwords/sessions/rate limiting/2FA/RSA-OAEP | `src/providers/portal.ts` |
| Biometric 2FA: hybrid encryption / single-use nonce / lockout / enrollment ticket / asset allowlist | `src/providers/portal.ts` |
| Prototype pollution protection | `src/expose.ts` |
| Orphan process cleanup | `src/guardian.ts` `src/cleanup.ts` |
| Atomic tool downloads | `src/tools.ts` |
| Tunnel parameter validation (ssh option injection / frpc INI injection / name path traversal / port range) | `src/validation.ts` |
| Explicit `command` opt-in (daemon RPC dangerous gate) | `src/daemon-server.ts` `tunnel.add` |
| UI CSRF (same-origin + token) | `src/ui.ts` |
| Windows IPC secret authentication | `src/daemon-server.ts` `src/daemon.ts` |
| Auth username gate (YAML keys / htpasswd lines / filename root fix) | `src/validation.ts` `validateUserName`; `src/providers/{basic,portal,authelia}.ts`; `src/daemon-server.ts` |
| oauth2-proxy TOML injection (OIDC parameter validation + escaping) | `src/providers/oauth2-proxy.ts` `src/validation.ts` |
| authelia users_database.yml YAML escaping | `src/authelia.ts` `serializeUsers` |
| autheliaReloadCmd blocked over IPC | `src/daemon-server.ts` `expose` |
