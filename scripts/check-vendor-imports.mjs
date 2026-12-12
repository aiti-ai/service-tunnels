#!/usr/bin/env node
/**
 * check-vendor-imports.mjs — the vendored upgrade core must import what it calls.
 *
 * Why this exists: `src/upgrade/vendor/**` is plain CommonJS, so `tsc --noEmit` never
 * looks at it, and its Windows-only branches cannot execute on a Linux CI runner. A
 * helper that is used but missing from a file's `require()` destructuring therefore
 * survives every gate and only fails at runtime, on a real host, mid-upgrade —
 * 0.6.5 shipped exactly that (`isHighestLevelDenied` was added to lib/util.js and
 * called from core.js's handoff without being imported, so every non-elevated
 * Windows host died with `ReferenceError` instead of degrading).
 *
 * The check is deliberately narrow to stay false-positive free:
 *   1. every vendored file must pass `node --check` (syntax / accidental truncation)
 *   2. an identifier that a file *calls* and that the module it requires *exports*
 *      must appear in that file's destructuring for that module.
 * Anything else (locals with the same name, re-exports, indirect calls) is ignored.
 *
 * Usage: node scripts/check-vendor-imports.mjs [--verbose]
 * Exit: 0 clean · 1 findings
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VENDOR = join(REPO, "src", "upgrade", "vendor");
const require = createRequire(import.meta.url);
const VERBOSE = process.argv.includes("--verbose");

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (entry.name.endsWith(".js")) out.push(full);
  }
  return out;
}

/** Names the file defines itself anywhere (function/const/let/var/class) — a local
 *  definition legitimately shadows a same-named export of a module it requires. */
function locallyDefined(source) {
  const names = new Set();
  for (const match of source.matchAll(/(?:function|class)\s+([A-Za-z_$][\w$]*)/g)) names.add(match[1]);
  for (const match of source.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g)) names.add(match[1]);
  for (const match of source.matchAll(/(?:const|let|var)\s*\{([^}]+)\}\s*=/g)) {
    for (const part of match[1].split(",")) {
      const name = part.trim().split(":").pop().trim().split("=")[0].trim();
      if (name) names.add(name);
    }
  }
  return names;
}

/** `const {a, b: c} = require("./x")` occurrences (any scope) → target → imported names. */
function destructuredRequires(source) {
  const map = new Map();
  const pattern = /const\s*\{([^}]+)\}\s*=\s*require\(\s*["']([^"']+)["']\s*\)/g;
  for (const match of source.matchAll(pattern)) {
    const target = match[2];
    if (!target.startsWith(".")) continue;
    const names = match[1]
      .split(",")
      .map((part) => part.trim().split(":")[0].trim())
      .filter(Boolean);
    const bucket = map.get(target) ?? new Set();
    for (const name of names) bucket.add(name);
    map.set(target, bucket);
  }
  return map;
}

export function checkVendorImports({ vendor = VENDOR, repo = REPO } = {}) {
const findings = [];
const files = walk(vendor);

for (const file of files) {
  const source = readFileSync(file, "utf8");
  const rel = relative(repo, file).split("\\").join("/");

  // 1) syntax
  try {
    execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
  } catch (error) {
    findings.push(`${rel}: node --check failed — ${String(error.stderr || error.message).trim().split("\n").slice(-3).join(" ")}`);
    continue;
  }

  // 2) called-but-not-imported helpers
  const imported = destructuredRequires(source);
  const local = locallyDefined(source);
  for (const [target, names] of imported) {
    let exported;
    try {
      exported = Object.keys(require(join(dirname(file), target)));
    } catch {
      continue; // optional / env-dependent module: its own load is not this check's job
    }
    for (const name of exported) {
      if (names.has(name) || local.has(name)) continue;
      if (!new RegExp(`(?<![.\\w$])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\(`).test(source)) continue;
      findings.push(`${rel}: calls ${name}() from ${target} but never imports it (ReferenceError at runtime)`);
    }
  }
  if (VERBOSE) console.log(`[check-vendor-imports] ${rel} ok`);
}

  return { findings, files };
}

// CLI entry (imported by the test as well, so the guard itself is covered)
const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const { findings, files } = checkVendorImports();
  if (findings.length) {
  console.error("[check-vendor-imports] FAIL");
  for (const finding of findings) console.error(`  ✗ ${finding}`);
    console.error(`\n${findings.length} finding(s) in the vendored upgrade core.`);
    process.exit(1);
  }
  console.log(`[check-vendor-imports] ✓ ${files.length} vendored file(s): syntax ok, every called helper is imported`);
}