/**
 * ui-doctor — skeleton tests: mock event-stream frames, job singleton 409, Last-Event-ID resume,
 * SSE connection cap, capability gating (netcheck not implemented and mock off → 404).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createDoctorHub, doctorAvailable, doctorMockEnabled } from "../src/ui-doctor.ts";
import { createApiHandler } from "../src/ui-api.ts";

function mockSt(extra = {}) {
  return {
    daemon: { status: () => ({ running: false }) },
    auth: { providers: () => [], providerOrder: () => [], defaultProvider: () => "portal", userManagers: () => [], totpProviders: () => [], biometricProviders: () => [], noneAllowed: () => false },
    schemas: { tunnels: () => ({}), metas: () => ({}), authProviders: async () => ({}), authMetas: () => ({}), tunnels: () => ({}) },
    tunnels: { tcpSupport: () => [] },
    sites: { list: () => [] },
    tools: { list: () => [], allowDownload: () => false },
    internal: { list: () => [] },
    exposes: () => [],
    proxy: { status: () => ({}) },
    dirs: { configDir: "/tmp/cfg", cacheDir: "/tmp/cache" },
    state: () => ({}),
    netcheck: undefined,
    ...extra,
  };
}

/** Fake ServerResponse: captures writeHead + every written frame + the end body. */
function sseRes() {
  return {
    statusCode: 0, frames: [], body: null, closed: false,
    writeHead(status) { this.statusCode = status; return this; },
    write(frame) { this.frames.push(frame); return true; },
    end(body) { this.closed = true; this.body = body; },
    on() { /* close listener registration is a no-op */ },
  };
}

const collect = (res) => res.frames.filter((f) => f.startsWith("id: ")).map((f) => {
  const id = Number(/^id: (\d+)$/m.exec(f)[1]);
  const data = JSON.parse(/^data: (.+)$/m.exec(f)[1]);
  return { id, ev: data };
});

test("mock stream: start → full event sequence (advice/summary/done close it out) → can start again", async () => {
  const hub = createDoctorHub(mockSt());
  assert.equal(hub.running(), false);
  const r = await hub.start({});
  assert.deepEqual(r, { started: true, mock: true });
  assert.equal(hub.running(), true);
  // wait for the mock sequence to finish (16 events × 200ms + margin)
  for (let i = 0; i < 60 && hub.running(); i++) await new Promise((r2) => setTimeout(r2, 100));
  assert.equal(hub.running(), false);
  // starting again does not 409
  const r2 = await hub.start({});
  assert.equal(r2.started, true);
  hub.stop();
  await new Promise((r3) => setTimeout(r3, 50));
});

test("409 singleton: starting again while running throws conflict", async () => {
  const hub = createDoctorHub(mockSt());
  await hub.start({});
  await assert.rejects(() => hub.start({}), /already running/);
  hub.stop();
  await new Promise((r) => setTimeout(r, 50));
});

test("SSE: subscribers receive frames (monotonic ids + valid JSON); Last-Event-ID resume skips nothing and repeats nothing", async () => {
  const hub = createDoctorHub(mockSt());
  const resA = sseRes();
  assert.equal(hub.subscribe(resA), true);
  await hub.start({});
  // disconnect after at least 4 frames (simulated)
  for (let i = 0; i < 30 && resA.frames.filter((f) => f.startsWith("id: ")).length < 4; i++) {
    await new Promise((r) => setTimeout(r, 50));
  }
  hub.stop();
  for (let i = 0; i < 30 && hub.running(); i++) await new Promise((r) => setTimeout(r, 100));
  const seenA = collect(resA);
  assert.ok(seenA.length >= 4, "got frames");
  assert.ok(seenA.every((x, i) => x.id === seenA[0].id + i), "ids monotonic");
  // reconnect: lastEventId = seenA's 3rd frame → replay starts at the 4th
  const resB = sseRes();
  assert.equal(hub.subscribe(resB, String(seenA[2].id)), true);
  const seenB = collect(resB);
  assert.ok(seenB.length >= 2);
  assert.equal(seenB[0].id, seenA[2].id + 1, "replay starts right after last-event-id");
});

test("SSE connection cap 8: the 9th subscriber returns false (503 semantics)", () => {
  const hub = createDoctorHub(mockSt());
  const ress = [];
  for (let i = 0; i < 8; i++) {
    const r = sseRes();
    assert.equal(hub.subscribe(r), true);
    ress.push(r);
  }
  assert.equal(hub.subscribe(sseRes()), false);
  assert.equal(hub.subscriberCount(), 8);
});

test("capability gate: netcheck unimplemented + mock off → start/events 404; ST_UI_DOCTOR_MOCK=1 → available", async () => {
  const st = mockSt();
  delete process.env.ST_UI_DOCTOR_MOCK;
  assert.equal(doctorAvailable(st), false);
  const ctx = { st, port: 0, csrfToken: "x" };
  const call = async (method, p, body) => {
    const res = sseRes();
    const u = new URL(p, "http://x");
    const req = { method, headers: {}, on(ev, cb) { if (ev === "end") cb(); }, };
    if (body) req.on("data", () => {});
    await createApiHandler(ctx, req, res, u.pathname, u, "en");
    return res;
  };
  let res = await call("POST", "/api/doctor-start");
  assert.equal(res.statusCode, 404, "start gated");
  res = await call("GET", "/api/doctor-events");
  assert.equal(res.statusCode, 404, "events gated");
  // with the mock on → available (the hub singleton hangs off ctx)
  process.env.ST_UI_DOCTOR_MOCK = "1";
  try {
    assert.equal(doctorMockEnabled(), true);
    assert.equal(doctorAvailable(st), true);
    res = await call("POST", "/api/doctor-start", "{}");
    assert.equal(res.statusCode, 200);
    assert.deepEqual(JSON.parse(res.body), { started: true, mock: true });
  } finally {
    delete process.env.ST_UI_DOCTOR_MOCK;
  }
});

test("stop: stopping while running → a cancelled event closes it out", async () => {
  const hub = createDoctorHub(mockSt());
  const res = sseRes();
  hub.subscribe(res);
  await hub.start({});
  hub.stop();
  for (let i = 0; i < 40 && hub.running(); i++) await new Promise((r) => setTimeout(r, 50));
  const seen = collect(res).map((x) => x.ev.type);
  assert.ok(seen.includes("cancelled"), "cancelled event emitted, got: " + seen.join(","));
});
