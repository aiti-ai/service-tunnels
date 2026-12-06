# st-demo-service

Minimal HTTP service used by the service-tunnels lifecycle demos. It is a
disposable target: register it under any service manager, probe it with the
`service-tunnels` run-form library, drive stop/start through the detected
control commands, apply env updates, upgrade it end to end, and roll back —
without ever touching a real deployment.

## Run

```sh
PORT=30180 node bin/st-demo-service.mjs
```

## Endpoints

| Route       | Response                                                      |
| ----------- | ------------------------------------------------------------- |
| `/healthz`  | `200 ok` (liveness)                                            |
| `/version`  | `{"name","version"}` (upgrade assertions)                      |
| `/info`     | `{"name","version","pid","uptimeMs","port","env"}` (env is a whitelist subset: `PORT`, `DEMO_TAG`, `NODE_ENV`) |

## Container

```sh
docker build -t st-demo-service:<version> .
docker run --rm -p 30180:30180 st-demo-service:<version>
```
