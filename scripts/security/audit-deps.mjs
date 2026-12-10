#!/usr/bin/env node
/* global process, console */
// Dependency audit used by .github/workflows/security.yml.
//
//   node scripts/security/audit-deps.mjs lockfile [dir ...]   runtime deps of each package-lock.json (dev tools left out)
//   node scripts/security/audit-deps.mjs specifiers [dir ...] packages imported as `npm:<name>@<version>`
//                                                             by Base44/Deno functions (default dir: base44)
// Options: --level <low|moderate|high|critical> (default high): fail at or above this.
//          --all: in lockfile mode, include dev dependencies too (the weekly report).
//
// `npm:` imports never appear in package-lock.json, so a plain `npm audit` of
// the app doesn't see them. Specifiers mode copies every pinned import into a
// throwaway lockfile and audits that.
//
// Accepted risks live in security/audit-exceptions.json:
//   { "exceptions": [ { "advisory": "GHSA-xxxx-xxxx-xxxx", "reason": "…", "expires": "2027-03-31" } ] }
// An expired exception stops counting, so the finding comes back for review.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const LEVELS = ['info', 'low', 'moderate', 'high', 'critical'];
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const [mode, ...rest] = process.argv.slice(2);
let level = 'high';
let all = false;
const dirs = [];
for (let i = 0; i < rest.length; i++) {
  if (rest[i] === '--level') level = rest[++i];
  else if (rest[i] === '--all') all = true;
  else dirs.push(rest[i]);
}
if (!['lockfile', 'specifiers'].includes(mode)) {
  console.error('usage: audit-deps.mjs <lockfile|specifiers> [--level high] [--all] [dir ...]');
  process.exit(2);
}
if (!LEVELS.includes(level)) throw new Error(`--level must be one of ${LEVELS.join(', ')}`);

// ── accepted risks ──────────────────────────────────────────────────────────
const today = new Date().toISOString().slice(0, 10);
const excepted = new Set();
const EXC = 'security/audit-exceptions.json';
if (existsSync(EXC)) {
  for (const e of JSON.parse(readFileSync(EXC, 'utf8')).exceptions || []) {
    if (!e.advisory || !e.reason || !/^\d{4}-\d{2}-\d{2}$/.test(e.expires || '')) {
      throw new Error(`${EXC}: every exception needs advisory, reason and expires (YYYY-MM-DD)`);
    }
    if (e.expires < today) console.log(`::warning::Exception for ${e.advisory} expired on ${e.expires}; it no longer applies.`);
    else excepted.add(e.advisory);
  }
}
const ghsa = (url = '') => url.split('/').pop();

function audit(cwd, extra = []) {
  try {
    return JSON.parse(execFileSync(npm, ['audit', '--json', ...extra], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], maxBuffer: 64 << 20 }));
  } catch (e) {
    if (!e.stdout) throw e;
    return JSON.parse(e.stdout); // npm audit exits non-zero when it finds anything
  }
}

// A package counts when it has an advisory that isn't excepted, or depends on
// a package that counts.
function report(label, result) {
  const vulns = result.vulnerabilities || {};
  const memo = new Map();
  const counts = (name, seen = new Set()) => {
    if (memo.has(name)) return memo.get(name);
    if (seen.has(name) || !vulns[name]) return false;
    seen.add(name);
    const v = vulns[name];
    const hit = v.via.some((x) => (typeof x === 'object' ? !excepted.has(ghsa(x.url)) : counts(x, seen)));
    memo.set(name, hit);
    return hit;
  };
  const list = Object.values(vulns).sort((a, b) => LEVELS.indexOf(b.severity) - LEVELS.indexOf(a.severity));
  const failing = [];
  console.log(`\n== ${label}: ${list.length ? list.length + ' vulnerable package(s)' : 'no known vulnerabilities'}`);
  for (const v of list) {
    const live = counts(v.name);
    const titles = v.via.filter((x) => typeof x === 'object').map((x) => `${x.title} (${ghsa(x.url)}${excepted.has(ghsa(x.url)) ? ', excepted' : ''})`);
    console.log(`  ${v.severity.padEnd(8)} ${v.name}${titles.length ? ': ' + titles.join('; ') : ' (through ' + v.via.join(', ') + ')'}${live ? '' : '  [accepted]'}`);
    if (live && LEVELS.indexOf(v.severity) >= LEVELS.indexOf(level)) failing.push(v.name);
  }
  return failing;
}

let failing = [];
if (mode === 'lockfile') {
  for (const dir of dirs.length ? dirs : ['.']) {
    if (!existsSync(join(dir, 'package-lock.json'))) throw new Error(`${dir}: no package-lock.json`);
    failing.push(...report(`${dir}/package-lock.json${all ? '' : ' (runtime dependencies)'}`, audit(dir, all ? [] : ['--omit=dev'])));
  }
} else {
  const SKIP = new Set(['node_modules', '.git', 'dist', 'build']);
  const files = [];
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      if (SKIP.has(name)) continue;
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(m?[jt]sx?)$/.test(name)) files.push(p);
    }
  };
  for (const d of dirs.length ? dirs : ['base44']) if (existsSync(d)) walk(d);
  // Pinned specifiers only: npm:foo@${v} can't be resolved statically.
  const RE = /['"]npm:((?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+)@([^'"/${}]+)(?:\/[^'"]*)?['"]/gi;
  const found = new Map();
  for (const f of files) for (const m of readFileSync(f, 'utf8').matchAll(RE)) {
    const key = `${m[1]}@${m[2]}`;
    found.set(key, (found.get(key) || 0) + 1);
  }
  if (!found.size) {
    console.log('No pinned npm: imports found.');
    process.exit(0);
  }
  console.log(`Pinned npm: imports in ${files.length} file(s):`);
  for (const [k, c] of found) console.log(`  ${k}  (${c} import${c === 1 ? '' : 's'})`);
  const deps = {};
  [...found.keys()].sort().forEach((k, i) => {
    const at = k.lastIndexOf('@');
    deps[`spec-${i}`] = `npm:${k.slice(0, at)}@${k.slice(at + 1)}`; // aliases let two versions coexist
  });
  const work = mkdtempSync(join(tmpdir(), 'npm-specifiers-'));
  try {
    writeFileSync(join(work, 'package.json'), JSON.stringify({ name: 'npm-specifiers', version: '0.0.0', private: true, dependencies: deps }));
    execFileSync(npm, ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: work, stdio: ['ignore', 'ignore', 'inherit'] });
    failing = report('npm: imports', audit(work));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (failing.length) {
  console.log(`\nFAIL: ${failing.length} package(s) at ${level} or above: ${[...new Set(failing)].join(', ')}.`);
  console.log(`Upgrade them, or record an accepted risk with a reason and expiry date in ${EXC}.`);
  process.exit(1);
}
console.log(`\nOK: nothing at ${level} or above that isn't accepted.`);
