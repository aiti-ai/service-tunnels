# ipc-client-go — minimal daemon IPC client (L3 reference implementation)

Talk to the service-tunnels daemon's JSON-RPC directly from any language (no Node/JS needed):
one JSON request/response per line over a unix socket. The full protocol spec lives in
`docs/adaptation-kit.md §3` (addressing / framing / method catalogue / security boundary).

## Build and run

```bash
go build .
./ipc-client-go ping                       # connectivity (requires `sts daemon start`)
./ipc-client-go -port 5173 -tunnel cloudflared -auth auto expose   # expose
./ipc-client-go tunnels                     # list tunnels (including url)
```

## Integration points

- Address: `<cacheDir>/state.json → daemon.ipc` (default `~/.cache/service-tunnels/state.json`)
- Request: `{"id":1,"method":"expose","params":{...}}\n`
- Response: `{"id":1,"result":{...}}\n` or `{"id":1,"error":"..."}\n`
- Windows: `tcp://127.0.0.1:<port>` + HTTP POST + the `x-service-tunnels-auth` header
  (this example only demonstrates the POSIX unix-socket path)

## Security boundary (what clients must know)

- `type:"command"` tunnels require an explicit `dangerous:true`;
- auth none is rejected when the host forbids it (sticky switch);
- Operator-only parameters such as `autheliaReloadCmd` cannot cross IPC.
