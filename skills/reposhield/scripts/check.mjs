#!/usr/bin/env node
// Lanza el comprobador de RepoShield (tools/check.mjs) desde la skill, con los mismos argumentos y el mismo
// código de salida. Lo busca en: REPOSHIELD_HOME, la copia de RepoShield que contiene esta skill
// (resolviendo enlaces simbólicos) y ~/.reposhield. Si no lo encuentra, sale con 3 y explica cómo instalarlo.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fs.realpathSync(fileURLToPath(import.meta.url)));
const homes = [process.env.REPOSHIELD_HOME, path.resolve(here, '..', '..', '..'), path.join(os.homedir(), '.reposhield')];
const checker = homes.filter(Boolean).map((h) => path.join(h, 'tools', 'check.mjs')).find((p) => fs.existsSync(p));

if (!checker) {
  console.error('RepoShield not found (looked in REPOSHIELD_HOME, around this skill and in ~/.reposhield).\n'
    + 'Install it with: git clone --depth 1 https://github.com/m00nl1ght212/RepoShield ~/.reposhield');
  process.exit(3);
}
const r = spawnSync(process.execPath, [checker, ...process.argv.slice(2)], { stdio: 'inherit' });
if (r.error) console.error(`RepoShield could not start: ${r.error.message}`);
process.exit(r.status ?? 2);
