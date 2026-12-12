# Auth, sites and users

Authentication runs on the local port side. A tunnel never authenticates; it only carries traffic to the gateway or proxy that does.

## Gateway modes

| Provider | `gatewayMode` | Protocol |
|---|---|---|
| `portal` | `forward-auth` | Built-in login page, session cookie, TOTP/2FA; no external binary |
| `authelia` | `forward-auth` | nginx `auth_request` probe; needs Redis |
| `basic` | `basic` | nginx `auth_basic` + htpasswd (no login page) |
| `oauth2-proxy` / `oauth2-<variant>` | `oauth2-proxy` | `/oauth2/` sidecar protocol (OIDC dance) |
| `token` | `token` | Bearer token probe for machine clients |

`--auth auto` uses the default provider (`portal`). `--auth <name>` selects one. `--auth none` disables auth (only acceptable for local `proxy` mode).

## Sites (auth realms)

A site = one provider instance + its own user store + base path + policy (+ optional domain/vhost label). `default` always exists.

```bash
sts site list
sts site add services --provider basic
sts site add host --provider portal --domain web.example.com
sts expose 5173 --mode proxy --auth auto --site services
sts site show services
sts site remove services
```

Per-site storage is isolated under the cache directory (`tmp/sites/<site>/...`), so users and tokens never leak between sites. A vhost with an unknown site label returns 403.

## Users

```bash
sts auth user list [--site <s>] [--provider portal|authelia|basic|all]
sts auth user add alice [--password <pw>] [--display-name "Alice"] [--site <s>]
sts auth user set-password alice [--site <s>]
sts auth user remove alice [--site <s>]
```

`provider=all` (default) covers every provider with its own store: `authelia` (`users_database.yml`, argon2), `basic` (APR1 htpasswd), `portal` (`users.json`, scrypt). List responses mask secrets.

The portal break-glass user is created on first initialization (`<configDir>/initial-user.txt`, printed once) or by `auth user add`. It stops working once a real user exists.

## Bearer tokens (machine clients)

```bash
sts auth token create --description "ci api" [--expires +30d|2030-01-01|never] [--site <s>]
sts auth token list [--site <s>]
sts auth token revoke <id> [--site <s>]
```

The token is shown once at creation. Clients send `Authorization: Bearer <token>`: no login page, no cookies. Only a hash is stored; expired tokens are purged lazily.

## TOTP / biometrics

```bash
sts auth totp enroll alice [--site <s>] [--label "laptop"]
sts auth totp status alice
sts auth totp disable alice
sts auth biometric enroll-url alice [--method face|voice]
```

## Bypass paths

`--bypass-path /health --bypass-path /metrics` skips auth for matching prefixes. Rules:

- prefix match (`/health` covers `/health/...`);
- path is validated (no `;{}'"\``, whitespace, newlines or `..`);
- `/` is forbidden (it would bypass everything);
- bypassed paths are public: only expose genuinely public endpoints.

## Panel gate

`sts ui` is gated by the portal provider by default: unauthenticated pages 302 to the login page, `/api/*` returns 401 JSON, and an unreachable provider fails closed. `--auth none` explicitly disables the gate (loopback + Host allowlist + CSRF still apply). Cookies are per-host, so the panel and an exposed vhost ask separately.

## Config and secrets

- `service-tunnels.json` holds provider credentials; presets are AES-256-GCM encrypted with a key in `<cacheDir>/presets.key`.
- `sts config show` masks secrets. Never print config files or tokens into chat or commits.
- Auth flags: `--provider-set k=v` (flat `oidc.issuerUrl=...` becomes nested).
