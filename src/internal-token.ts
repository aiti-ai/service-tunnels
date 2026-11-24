import { randomBytes, createHash, timingSafeEqual } from "crypto";

/**
 * In-memory rotating token ring — the internal trusted-client bypass mechanism.
 *
 * **Never persisted** (process memory only; everything is invalid after a restart), TTL, periodic rotation with a natural overlap
 * window (old tokens stay valid within their own TTL; rotate only mints a new token, so in-flight
 * requests never suddenly get 401 from a rotate).
 *
 * Purpose: once an embedder (e.g. the aiti-ai service-tunnels extension) takes over login and intercepts every request,
 * requests the AI makes internally with curl / fetch would be blocked by auth. This mechanism provides a
"temporary internal token": when the host spawns a child process (the AI's bash) it injects
 * `ST_INTERNAL_TOKEN` through the environment (see `envForChild()`), and child requests carrying
 * `Authorization: Bearer <token>` and it is let through — the generic internal bypass of `gateBackend`
 * (ahead of basic / token / forward-auth), covering every vhost regardless of site/provider.
 *
 * Differences from the persisted `providers/token.ts`:
 *   - persisted tokens: long-lived, manageable/revocable, isolated per site, sha256 on disk — suited to
 *     "long-term machine-client credentials" such as CI/scripts;
 *   - in-memory ring: process-level temporary credentials, auto-rotated, never persisted, global to the instance — suited to
 *     "session-level access for AI child processes", invalid on restart, leak window = TTL.
 *
 * Security model:
 *   - token = `sti_` prefix + 24 bytes base64url (~192-bit entropy); the prefix makes logs easy to spot
 *   - the ring stores only sha256 hashes; **the single exception** is the current (newest) entry, kept in plaintext so
 *     `envForChild()` can re-inject it into child processes (after a rotate the old entry's plaintext is cleared immediately, leaving only its hash)
 *   - constant-time verification (timingSafeEqual), fail-closed
 *   - TTL + periodic rotate: old tokens are pruned once their own TTL expires
 *   - everything is invalid when the process exits (nothing on disk = nothing left behind)
 *
 * Reservation for process-credential tracing (idea 2): this module only verifies tokens. The probe that looks up
 * "request came from an internal child process" via marker + `/proc` lives in `createLinuxProcessProbe`
 * (a separate export, not wired into the proxy by default — embedders opt in, keeping /proc out of the
 * core path).
 */

export interface InternalTokenRingOptions {
  /** Validity of a single token (ms). Default 15 minutes. */
  ttlMs?: number;
  /** Rotation interval (ms): a new token is minted every interval. Default ttlMs / 3.
   *  overlap = ttlMs - rotateIntervalMs (old tokens stay valid within their own TTL, so requests in flight at
   *  rotate time do not get 401). Positive overlap requires ttlMs > rotateIntervalMs;
   *  when equal, rotate expires immediately and there is no overlap. */
  rotateIntervalMs?: number;
  /** Ring capacity limit (how many historical tokens to keep for overlap verification). Default 3.
   *  Larger tolerates older tokens that have not rotated for a long time, at a small memory and verification cost. */
  ringSize?: number;
  /** Prefix (for log identification). Default "sti_". */
  prefix?: string;
  /** Whether to start the automatic rotation timer (default true). Tests can pass false and rotate manually. */
  autoRotate?: boolean;
}

interface RingEntry {
  /** Plaintext token — kept only for the current (newest) entry, for repeated envForChild injection.
   *  Older entries are blanked after demotion (only the hash remains for overlap verification). */
  token: string | null;
  hash: string;
  issuedAt: number;
  expiresAt: number;
}

/** In-memory rotating token ring (never persisted). */
export class InternalTokenRing {
  readonly #ttlMs: number;
  readonly #rotateIntervalMs: number;
  readonly #ringSize: number;
  readonly #prefix: string;
  #ring: RingEntry[] = [];
  #timer: ReturnType<typeof setInterval> | null = null;

  constructor(opts: InternalTokenRingOptions = {}) {
    const ttl = opts.ttlMs ?? 15 * 60_000;
    const rotate = opts.rotateIntervalMs ?? Math.max(1, Math.floor(ttl / 3));
    if (rotate > ttl) {
      // A rotate interval longer than the TTL makes no sense (it would rotate after the old token expired) — clamp to the TTL
      // and log a warning (no throw: throwing during construction would break host startup).
      // eslint-disable-next-line no-console
      console.warn(`[service-tunnels] internal-token: rotateIntervalMs (${rotate}) > ttlMs (${ttl}), clamping to ttl`);
    }
    this.#ttlMs = ttl;
    this.#rotateIntervalMs = Math.min(rotate, ttl);
    this.#ringSize = Math.max(2, opts.ringSize ?? 3);
    this.#prefix = opts.prefix ?? "sti_";
    this.#spawn();
    if (opts.autoRotate !== false) this.#scheduleRotate();
  }

  #spawn(): void {
    const token = this.#generate();
    const now = Date.now();
    // Demote old entries: drop the plaintext, keep only the hash (still verifiable during the overlap window)
    for (const e of this.#ring) e.token = null;
    this.#ring.push({ token, hash: this.#hash(token), issuedAt: now, expiresAt: now + this.#ttlMs });
    this.#prune();
  }

  #generate(): string {
    return `${this.#prefix}${randomBytes(24).toString("base64url")}`;
  }

  #hash(token: string): string {
    return createHash("sha256").update(token, "utf8").digest("hex");
  }

  #scheduleRotate(): void {
    this.#timer = setInterval(() => this.rotate(), this.#rotateIntervalMs);
    this.#timer.unref?.();
  }

  #prune(): void {
    const now = Date.now();
    this.#ring = this.#ring
      .filter((e) => e.expiresAt > now) // drop expired ones
      .slice(-this.#ringSize); // keep the most recent ringSize entries
  }

  /** Manual rotation: mint a new token, demote old entries (clear plaintext, keep hashes), trim the ring.
   *  Called manually by tests / when a leak is suspected. The timer also calls it every rotateIntervalMs. */
  rotate(): void {
    this.#spawn();
  }

  /** Plaintext of the current token (for envForChild to inject into child processes). Spawns one first when the ring is empty/expired. */
  currentToken(): string {
    this.#prune();
    let cur = this.#ring[this.#ring.length - 1];
    if (!cur || cur.expiresAt <= Date.now()) {
      this.#spawn();
      cur = this.#ring[this.#ring.length - 1]!;
    }
    if (cur.token === null) {
      // The current entry's plaintext was cleared (should not happen — the newest entry always has it) → regenerate
      const token = this.#generate();
      cur.token = token;
      cur.hash = this.#hash(token);
      cur.issuedAt = Date.now();
      cur.expiresAt = Date.now() + this.#ttlMs;
    }
    return cur.token;
  }

  /**
   * Environment fragment for the host to inject when spawning child processes:
   *
   * ```ts
   * spawn(cmd, args, { env: { ...process.env, ...st.internal.envForChild() } })
   * ```
   *
   * The child's curl just carries `Authorization: Bearer $ST_INTERNAL_TOKEN` and is let through.
   * `ST_INTERNAL_TOKEN_EXPIRES` is the current token's expiry epoch ms — the child can re-read it before
   * expiry (the host respawns or refreshes over IPC).
   */
  envForChild(): { ST_INTERNAL_TOKEN: string; ST_INTERNAL_TOKEN_EXPIRES: string } {
    const token = this.currentToken();
    const cur = this.#ring[this.#ring.length - 1]!;
    return {
      ST_INTERNAL_TOKEN: token,
      ST_INTERNAL_TOKEN_EXPIRES: String(cur.expiresAt),
    };
  }

  /**
   * In-process check: `Authorization: Bearer <token>` matches any unexpired token in the ring.
   * Only `Bearer <token>` is accepted (RFC 6750; the scheme is case-insensitive).
   * Constant-time comparison, fail-closed.
   */
  verify(authorization: string | undefined): boolean {
    if (!authorization) return false;
    const m = /^Bearer\s+(\S+)$/i.exec(authorization.trim());
    if (!m) return false;
    const want = this.#hash(m[1]!);
    this.#prune();
    const now = Date.now();
    for (const e of this.#ring) {
      if (e.expiresAt <= now) continue;
      const a = Buffer.from(e.hash);
      const b = Buffer.from(want);
      if (a.length === b.length && timingSafeEqual(a, b)) return true;
    }
    return false;
  }

  /** Current ring status (debug / UI). Contains no secrets. */
  status(): {
    size: number;
    ttlMs: number;
    rotateIntervalMs: number;
    current: { issuedAt: number; expiresAt: number; rotatesAt: number } | null;
  } {
    this.#prune();
    const cur = this.#ring[this.#ring.length - 1];
    return {
      size: this.#ring.length,
      ttlMs: this.#ttlMs,
      rotateIntervalMs: this.#rotateIntervalMs,
      current: cur
        ? { issuedAt: cur.issuedAt, expiresAt: cur.expiresAt, rotatesAt: cur.issuedAt + this.#rotateIntervalMs }
        : null,
    };
  }

  /** Stop the timer and clear the ring (shutdown). */
  stop(): void {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = null;
    this.#ring = [];
  }
}
