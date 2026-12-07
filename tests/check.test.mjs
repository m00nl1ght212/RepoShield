// Pruebas del comprobador de línea de órdenes (tools/check.mjs) y del servidor MCP (tools/mcp.mjs).
//   node --test tests/check.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(fileURLToPath(new URL('..', import.meta.url)));
const CHECK = path.join(ROOT, 'tools', 'check.mjs');
const MCP = path.join(ROOT, 'tools', 'mcp.mjs');

function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'reposhield-check-'));
  for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
  test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
const run = (...args) => spawnSync(process.execPath, [CHECK, ...args, '--no-osv', '--lang', 'en'], { encoding: 'utf8' });

test('a serious problem exits with 1 and is explained', () => {
  const dir = project({ 'app.js': 'eval(location.hash);\n' });
  const r = run(dir);
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout, /\[high\] Code injection via eval\(\) — app\.js:1 \(inj-eval\)/);
  assert.match(r.stdout, /How to fix it: /);
  assert.equal(r.stderr, '');
});

test('once fixed it exits with 0, and --json gives the full report', () => {
  const dir = project({ 'app.js': 'console.log(JSON.parse(location.hash.slice(1)));\n', 'SECURITY.md': 'security@example.com\n' });
  const r = run(dir, '--json');
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const report = JSON.parse(r.stdout);
  assert.equal(report.meta.kind, 'local');
  assert.ok(!report.findings.some((f) => f.sev === 'critical' || f.sev === 'high'));
});

test('--sarif gives SARIF 2.1.0 with the finding at its line', () => {
  const dir = project({ 'app.js': 'eval(location.hash);\n' });
  const r = run(dir, '--sarif');
  const sarif = JSON.parse(r.stdout);
  assert.equal(sarif.version, '2.1.0');
  const res = sarif.runs[0].results.find((x) => x.ruleId === 'inj-eval');
  assert.equal(res.level, 'error');
  assert.deepEqual(res.locations[0].physicalLocation.region, { startLine: 1 });
  assert.equal(sarif.runs[0].tool.driver.rules.find((x) => x.id === 'inj-eval').properties['security-severity'], '8.0');
});

test('a false positive marked with reposhield-ignore no longer counts', () => {
  const dir = project({ 'app.js': '// reposhield-ignore-next-line inj-eval -- internal data only\neval(config);\n' });
  assert.equal(run(dir).status, 0);
});

test('a missing folder or address fails with 2', () => {
  assert.equal(run('not a target').status, 2);
});

test('the MCP server lists its tool and scans a folder', async () => {
  const dir = project({ 'app.js': 'eval(location.hash);\n' });
  const child = spawn(process.execPath, [MCP, '--lang', 'en'], { stdio: ['pipe', 'pipe', 'inherit'] });
  const replies = new Map();
  let buf = '';
  const done = new Promise((resolve) => child.stdout.on('data', (d) => {
    buf += d;
    for (let i; (i = buf.indexOf('\n')) >= 0; buf = buf.slice(i + 1)) { const m = JSON.parse(buf.slice(0, i)); replies.set(m.id, m); }
    if (replies.has(3)) resolve();
  }));
  const send = (m) => child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`);
  send({ id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
  send({ method: 'notifications/initialized' });
  send({ id: 2, method: 'tools/list' });
  send({ id: 3, method: 'tools/call', params: { name: 'reposhield_check', arguments: { target: dir } } });
  await done;
  child.kill();
  assert.equal(replies.get(1).result.serverInfo.name, 'reposhield');
  assert.deepEqual(replies.get(2).result.tools.map((t) => t.name), ['reposhield_check']);
  const call = replies.get(3).result;
  assert.equal(call.structuredContent.seriousLeft, true);
  assert.match(call.content[0].text, /inj-eval/);
});

// La skill (skills/reposhield) lanza el mismo comprobador, lo encuentre donde lo encuentre.
const SKILL = path.join(ROOT, 'skills', 'reposhield', 'scripts', 'check.mjs');
const skill = (script, env, ...args) => spawnSync(process.execPath, [script, ...args, '--no-osv', '--lang', 'en'], { encoding: 'utf8', env: { ...process.env, REPOSHIELD_HOME: '', ...env } });

test('the skill launcher runs the checker of the copy it lives in, also through a symlink', () => {
  const dir = project({ 'app.js': 'eval(location.hash);\n' });
  const direct = skill(SKILL, {}, dir);
  assert.equal(direct.status, 1, direct.stderr);
  assert.equal(direct.stdout, run(dir).stdout);
  const link = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'reposhield-skill-')), 'reposhield');
  fs.symlinkSync(path.dirname(path.dirname(SKILL)), link); // como ~/.claude/skills/reposhield
  test.after(() => fs.rmSync(path.dirname(link), { recursive: true, force: true }));
  assert.equal(skill(path.join(link, 'scripts', 'check.mjs'), {}, dir).status, 1);
});

test('the skill launcher exits with 3 and says how to install RepoShield when it cannot find it', () => {
  const alone = fs.mkdtempSync(path.join(os.tmpdir(), 'reposhield-alone-'));
  test.after(() => fs.rmSync(alone, { recursive: true, force: true }));
  const copy = path.join(alone, 'a', 'b', 'check.mjs');
  fs.mkdirSync(path.dirname(copy), { recursive: true });
  fs.copyFileSync(SKILL, copy);
  const r = skill(copy, { HOME: alone, USERPROFILE: alone }, '.');
  assert.equal(r.status, 3);
  assert.match(r.stderr, /git clone --depth 1 https:\/\/github\.com\/m00nl1ght212\/RepoShield ~\/\.reposhield/);
});
