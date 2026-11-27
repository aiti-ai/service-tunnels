/**
 * Security regression — supply chain (audit 802a37c, round 2 group K):
 * vendored key generation, https-only tool sources, and archive extraction
 * that must never write outside its work directory.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { generateKeyPairSync, parseKey } from "../../src/ssh/vendor.ts";
import { TOOLS, extractInto } from "../../src/tools.ts";

const have = (bin, args = ["--version"]) => spawnSync(bin, args, { stdio: "ignore" }).status !== undefined && !spawnSync(bin, args, { stdio: "ignore" }).error;

test("vendored keygen: 4096 ed25519 keys parse with a 51-byte public blob", () => {
  let unparseable = 0;
  let badLength = 0;
  for (let i = 0; i < 4096; i++) {
    const kp = generateKeyPairSync("ed25519", { comment: `k${i}` });
    const parsed = parseKey(kp.public);
    if (!parsed) { unparseable++; continue; }
    if (parsed.getPublicSSH().length !== 51) badLength++;
  }
  assert.equal(unparseable, 0);
  assert.equal(badLength, 0);
});

test("vendored keygen: ed25519 / RSA / ECDSA public keys all parse", () => {
  for (const kp of [generateKeyPairSync("ed25519", { comment: "e" }), generateKeyPairSync("rsa", { bits: 2048, comment: "r" }), generateKeyPairSync("ecdsa", { bits: 256, comment: "c" })]) {
    const parsed = parseKey(kp.public);
    assert.ok(parsed && parsed.getPublicSSH().length > 0);
  }
});

test("every built-in tool URL and mirror is https, with no TLS opt-out", () => {
  const urls = [];
  for (const def of Object.values(TOOLS)) {
    const d = def.download;
    if (!d) continue;
    for (const u of [d.url, ...(d.mirrors ?? [])]) if (typeof u === "string") urls.push(u);
  }
  assert.ok(urls.length > 0);
  assert.deepEqual(urls.filter((u) => !/^https:\/\//.test(u)), []);
  assert.doesNotMatch(readFileSync(join(import.meta.dirname, "../../src/tools.ts"), "utf8"), /rejectUnauthorized\s*:\s*false/);
});

test("archive extraction never writes outside the work dir (tar.gz ../ member)", { skip: !have("tar", ["--version"]) ? "tar not installed" : false }, () => {
  const base = mkdtempSync(join(tmpdir(), "st-sec-tar-"));
  const work = join(base, "work");
  mkdirSync(work, { recursive: true });
  const archive = join(base, "evil.tar.gz");
  writeFileSync(archive, gzipSync(makeTarEntry("../escape-tar", Buffer.from("x"))));
  try {
    extractInto(archive, work, "tar.gz");
  } catch {
    // a refusal is also acceptable — only the absence of an escape matters
  }
  assert.equal(existsSync(join(base, "escape-tar")), false);
  assert.equal(existsSync("/tmp/escape-tar"), false);
});

/** Minimal ustar entry (header + body + two zero blocks) with an arbitrary name. */
function makeTarEntry(name, data) {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, "utf8");
  header.write("0000644\0", 100, 8, "ascii");     // mode
  header.write("0000000\0", 108, 8, "ascii");     // uid
  header.write("0000000\0", 116, 8, "ascii");     // gid
  header.write(data.length.toString(8).padStart(11, "0") + "\0", 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii"); // mtime
  header.write("        ", 148, 8, "ascii");        // checksum: spaces while summing
  header.write("0", 156, 1, "ascii");               // typeflag: regular file
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  let sum = 0;
  for (const b of header) sum += b;
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  const body = Buffer.concat([header, data, Buffer.alloc((512 - (data.length % 512)) % 512, 0)]);
  return Buffer.concat([body, Buffer.alloc(1024, 0)]);
}

test("archive extraction never writes outside the work dir (zip ../ member)", { skip: !have("python3") ? "python3 not installed" : false }, () => {
  const base = mkdtempSync(join(tmpdir(), "st-sec-zip-"));
  const work = join(base, "work");
  mkdirSync(work, { recursive: true });
  const archive = join(base, "evil.zip");
  execFileSync("python3", ["-c", `import zipfile; z=zipfile.ZipFile(${JSON.stringify(archive)}, "w"); z.writestr("../escape-zip", "x"); z.writestr("ok.txt", "ok"); z.close()`]);
  try {
    extractInto(archive, work, "zip");
  } catch {
    // same: a refusal is fine
  }
  assert.equal(existsSync(join(base, "escape-zip")), false);
  assert.equal(existsSync("/tmp/escape-zip"), false);
});

test("a symlinked credential file is replaced, not followed (write path)", { skip: process.platform === "win32" ? "symlinks need privileges on Windows" : false }, async () => {
  const { createServiceTunnels } = await import("../../src/index.ts");
  const base = mkdtempSync(join(tmpdir(), "st-sec-symlink-"));
  const st = createServiceTunnels({ configDir: join(base, "cfg"), cacheDir: join(base, "cache"), guardian: false });
  try {
    const outside = join(base, "outside.txt");
    writeFileSync(outside, "OUTSIDE-SENTINEL");
    mkdirSync(join(base, "cache/tmp/token"), { recursive: true });
    const tokensPath = join(base, "cache/tmp/token/tokens.json");
    symlinkSync(outside, tokensPath);
    await st.auth.createToken({ provider: "token" });
    const stt = statSync(tokensPath);
    assert.equal(stt.isSymbolicLink(), false, "the link was replaced by a real file");
    assert.equal(stt.mode & 0o777, 0o600);
    assert.equal(readFileSync(outside, "utf8"), "OUTSIDE-SENTINEL", "the symlink target was not overwritten");
  } finally {
    await Promise.race([st.shutdown(), new Promise((r) => setTimeout(r, 1500))]);
  }
});
