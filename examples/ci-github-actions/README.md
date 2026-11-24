# Preview tunnels — GitHub Actions reference implementation (L1/L3)

Public previews for PR/staging environments: start the dev server → expose → machine access with a Bearer token.

## Workflow (.github/workflows/preview-tunnel.yml)

```yaml
name: preview-tunnel
on:
  pull_request:
  workflow_dispatch:
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - run: npm i -g service-tunnels     # installs the sts CLI (after the public npm release)
      - run: bash examples/ci-github-actions/preview-tunnel.sh
        env:
          PORT: 5173
          TUNNEL: cloudflared              # no account required; natapp suits CN runners
          AUTH: auto                       # Linux → authelia; basic/token also work
```

## Script behavior (preview-tunnel.sh)

1. Starts `npm run dev` in the background;
2. `sts expose <port> --json` (starts the daemon automatically) → prints the public URL + login page;
3. `sts auth token create --expires +1h` → a machine-access token (Bearer header,
   no login page, no cookies);
4. `curl -H "Authorization: Bearer st_xxx..." <url>/` verifies authenticated passthrough;
5. On exit, `sts stop-all` reclaims every child process (trap).

## Security

- Auth is on by default (`--auth auto`), so the public URL is never unauthenticated; machine access uses a short-lived token;
- The preview URL is random (cloudflared trycloudflare); its lifetime equals the job lifetime;
- If the app has public endpoints such as `/health`: `sts expose … --bypass-path /health` lets them through.
