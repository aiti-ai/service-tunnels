#!/usr/bin/env node
/**
 * check-skills.mjs - validate the Agent Skills shipped in skills/.
 *
 * Checks per skill directory:
 *   - SKILL.md exists and starts with YAML frontmatter
 *   - frontmatter has name + description
 *   - name matches its directory, is lowercase/digits/hyphens, <= 64 chars
 *   - description is non-empty and <= 1024 chars
 *   - every references/<file>.md mentioned in the skill exists
 *   - no private IPv4 hosts, absolute home paths or internal project names
 * Also checks that package.json ships "skills" in its files whitelist.
 *
 * Usage: node scripts/check-skills.mjs [--root <dir>]
 */

import { readdirSync, readFileSync, existsSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const argRoot = process.argv.indexOf("--root");
const root = resolve(argRoot > 0 ? process.argv[argRoot + 1] : join(here, ".."));

const errors = [];
const pass = [];
const fail = (msg) => errors.push(msg);

const skillsDir = join(root, "skills");
if (!existsSync(skillsDir) || !statSync(skillsDir).isDirectory()) {
  fail(`missing skills/ directory under ${root}`);
}

const forbidden = [
  [/\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b/, "private IPv4 address"],
  [/\/home\/[A-Za-z0-9._-]+\//, "absolute home path"],
  [/[A-Za-z]:\\\\?(?:Users|workspace)\\\\/, "absolute Windows path"],
  [/\bpi-work\b/, "internal project name"],
];

function parseFrontmatter(text) {
  if (!text.startsWith("---\n")) return null;
  const end = text.indexOf("\n---", 4);
  if (end < 0) return null;
  const block = text.slice(4, end);
  const fields = {};
  for (const line of block.split("\n")) {
    const m = /^([A-Za-z][\w-]*):\s*(.*)$/.exec(line);
    if (m) fields[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
  return fields;
}

const skillNames = [];
if (existsSync(skillsDir)) {
  for (const entry of readdirSync(skillsDir)) {
    const dir = join(skillsDir, entry);
    if (!statSync(dir).isDirectory()) continue;
    const file = join(dir, "SKILL.md");
    if (!existsSync(file)) {
      fail(`${entry}: missing SKILL.md`);
      continue;
    }
    skillNames.push(entry);
    const text = readFileSync(file, "utf8");
    const fm = parseFrontmatter(text);
    if (!fm) {
      fail(`${entry}: SKILL.md does not start with YAML frontmatter`);
      continue;
    }
    const name = fm.name ?? "";
    const description = fm.description ?? "";
    if (!name) fail(`${entry}: frontmatter is missing name`);
    if (!description) fail(`${entry}: frontmatter is missing description`);
    if (name && !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(name)) {
      fail(`${entry}: name "${name}" must be lowercase letters, digits and single hyphens`);
    }
    if (name.length > 64) fail(`${entry}: name is longer than 64 characters`);
    if (name && name !== entry) fail(`${entry}: name "${name}" does not match its directory`);
    if (description.length > 1024) fail(`${entry}: description is longer than 1024 characters`);

    for (const m of text.matchAll(/references\/[a-z0-9._-]+\.md/gi)) {
      const rel = m[0];
      if (!existsSync(join(dir, rel))) fail(`${entry}: mentioned ${rel} does not exist`);
    }
    for (const file of readdirSync(dir, { recursive: true })) {
      const full = join(dir, file);
      if (!statSync(full).isFile() || !/\.md$/.test(file)) continue;
      const body = readFileSync(full, "utf8");
      for (const [re, label] of forbidden) {
        if (re.test(body)) fail(`${entry}/${file}: contains a ${label}`);
      }
    }
    pass.push(`${entry} (${text.length} bytes)`);
  }
}

if (skillNames.length === 0) fail("no skills found under skills/");

const pkgPath = join(root, "package.json");
if (existsSync(pkgPath)) {
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  if (!Array.isArray(pkg.files) || !pkg.files.includes("skills")) {
    fail('package.json "files" does not include "skills"');
  }
}

for (const line of pass) console.log(`ok  ${line}`);
if (errors.length) {
  console.error(`\ncheck-skills: ${errors.length} problem(s)`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}
console.log(`\ncheck-skills: ${skillNames.length} skill(s) ok`);
