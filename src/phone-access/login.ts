// Signs in a phone that has just scanned the setup page's code, so that nobody
// types a password on it. The code carries a one-time login code; the phone app
// hands it in through the gate and gets a portal session cookie.
//
// A login code is good once, and for minutes: a photo of the page is worth no
// session later. Ported from upstream packaging/phone-access/login.mjs.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";

const SHOWN_MS = 10 * 60_000;
/** For a phone that scanned a code just before it went, and has yet to connect. */
const GRACE_MS = 2 * 60_000;
/** Nobody mistypes it, so a few wrong ones are someone guessing. */
const ATTEMPTS = 5;

export class LoginCode {
  #now: () => number;
  #codes: Array<{ code: string; until: number }> = [];
  #attempts = 0;

  constructor(now: () => number = Date.now) {
    this.#now = now;
  }

  #valid(): Array<{ code: string; until: number }> {
    return (this.#codes = this.#codes.filter(({ until }) => this.#now() < until));
  }

  /** The code to show: a new one when the last was used or has been there long enough. */
  get current(): string {
    const last = this.#valid().at(-1);
    if (last && last.until - this.#now() > GRACE_MS) return last.code;
    const code = randomBytes(16).toString("base64url");
    this.#codes.push({ code, until: this.#now() + SHOWN_MS + GRACE_MS });
    this.#attempts = ATTEMPTS;
    return code;
  }

  /** The code, now used up, if this is a good one; or null. */
  redeem(given: string): string | null {
    const right = this.#valid().find(({ code }) => {
      const a = Buffer.from(String(given));
      const b = Buffer.from(code);
      return a.length === b.length && timingSafeEqual(a, b);
    });
    if (right) this.#codes = this.#codes.filter((code) => code !== right);
    else if (--this.#attempts <= 0) this.#codes = [];
    return right ? right.code : null;
  }

  /** It got nobody in after all: good again, for as long as it was. */
  restore(code: string): void {
    this.#codes.unshift({ code, until: this.#now() + GRACE_MS });
  }
}

export interface LoginServerOptions {
  code: LoginCode;
  /** Mint a portal session for the phone; returns cookie strings or null. */
  redeem: () => Promise<string[] | null>;
  log?: (line: string) => void;
}

/** Answers the connections the gate hands it. */
export function loginServer({ code, redeem, log = () => {} }: LoginServerOptions): Server {
  return createServer(async (request, response) => {
    const answer = (status: number, body: unknown) => {
      if (response.headersSent) return;
      response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end(JSON.stringify(body));
    };
    let used: string | null = null;
    try {
      if (request.method !== "POST" || request.url !== "/") return answer(404, {});
      let text = "";
      for await (const chunk of request) {
        text += chunk;
        if (text.length > 256) return answer(413, {});
      }
      let parsed: { code?: unknown };
      try {
        parsed = JSON.parse(text) as { code?: unknown };
      } catch {
        return answer(400, {});
      }
      used = code.redeem(typeof parsed.code === "string" ? parsed.code : "");
      if (!used) {
        log("phone sign-in: wrong or expired code");
        return answer(401, {});
      }
      const cookies = await redeem();
      if (!cookies || cookies.length === 0) throw new Error("no portal session available");
      log("phone signed in");
      return answer(200, { cookies });
    } catch (error) {
      if (used) code.restore(used);
      log(`phone sign-in: ${error instanceof Error ? error.message : String(error)}`);
      answer(502, {});
    }
  });
}
