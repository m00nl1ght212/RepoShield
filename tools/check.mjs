#!/usr/bin/env node
// RepoShield sin navegador: el mismo análisis que la web y la app de escritorio, para la terminal y para
// el asistente de IA del editor, que lo vuelve a pasar después de cada arreglo hasta que no quede nada grave.
//
//   node tools/check.mjs [carpeta | usuario/repo | URL de GitHub o de una web]   (por defecto, la carpeta actual)
//     --types web,api,mobile   las mismas reglas que el informe (sin él, se detecta por los archivos)
//     --json                   el informe completo en JSON
//     --sarif                  formato SARIF, para la pestaña Security de GitHub (github/codeql-action/upload-sarif)
//     --lang es|en             idioma (por defecto, el del sistema)
//     --no-osv                 no consultar las librerías en OSV.dev
//
// Sale con 1 mientras quede algún problema crítico o alto, con 0 si no, y con 2 si el análisis falla.
// GITHUB_TOKEN se usa para repositorios privados o para más consultas a GitHub.
import fs from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

// El idioma se fija antes de cargar los módulos, que preparan sus textos al cargarse. Node no tiene
// localStorage (sin esto avisa en cada arranque): i18n.js lo lee dentro de un try.
Object.defineProperty(globalThis, 'localStorage', { value: undefined, configurable: true });
const langArg = process.argv.indexOf('--lang');
const { setLang, t } = await import('../js/i18n.js');
if (langArg > 0) setLang(process.argv[langArg + 1]);
const { scan } = await import('../js/worker.js');
const { loadEngine } = await import('../js/engine.js');
const { whatOf } = await import('../js/explain.js');
const { toSarif } = await import('../js/sarif.js');

const require = createRequire(import.meta.url);
const { inside, listFolder } = require('../electron/folder.js');
const ROOT = path.resolve(fileURLToPath(new URL('..', import.meta.url)));

/** Una carpeta del equipo leída con fs: los mismos archivos que ve la app de escritorio. */
class FolderSource {
  constructor(root) { this.root = root; }
  async load() {
    const { files, git } = await listFolder(this.root);
    return { fullName: path.basename(this.root), description: this.root, htmlUrl: null, private: true, branch: git?.branch || null, sha: git?.sha || null, git: !!git, subPath: '', truncated: false, files };
  }
  async fetchText(rel) {
    const real = await inside(this.root, rel); // nada fuera de la carpeta (../, enlaces simbólicos)
    if (!real) throw new Error('fuera de la carpeta');
    return fs.readFile(real, 'utf8');
  }
  blobUrl() { return null; }
}

/** Analiza una carpeta, un repositorio de GitHub o una web, y devuelve el informe (como el de la web). */
export async function check(target = '.', { types, osv = true, token = process.env.GITHUB_TOKEN } = {}) {
  const eng = await loadEngine(new Uint8Array(await fs.readFile(path.join(ROOT, 'wasm', 'engine.wasm'))));
  const isDir = await fs.stat(target).then((s) => s.isDirectory(), () => false);
  const options = { types: types || null, osv, maxFiles: 0, exactTypes: !!types };
  let local = null, source;
  if (isDir) {
    const real = await fs.realpath(target);
    local = { path: real, name: path.basename(real), base: 'file:///' };
    source = new FolderSource(real);
  }
  const t0 = performance.now();
  const r = await scan(eng, { input: target, token, local, source, options });
  delete r.alt;
  r.meta.durationMs = Math.round(performance.now() - t0);
  return r;
}

const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const where = (f) => (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : t('todo el proyecto', 'whole project'));
export const serious = (r) => r.findings.some((f) => f.sev === 'critical' || f.sev === 'high');

/** El informe en texto, pensado para que lo lea una persona o un asistente de IA. */
export function formatReport(r, max = 60) {
  const { meta, summary } = r;
  const out = [
    `RepoShield · ${meta.target}${meta.branch ? ` (${meta.branch}${meta.sha ? ` @ ${meta.sha.slice(0, 7)}` : ''})` : ''}`,
    `${t('Puntuación', 'Score')}: ${summary.score}/100 (${t('nota', 'grade')} ${summary.grade}) · ${SEV.map((k) => `${k} ${summary.bySev[k]}`).join(' · ')}`,
  ];
  if (!r.findings.length) out.push('', t('No queda ningún problema.', 'No problems left.'));
  else out.push('', t('Problemas, del más grave al menos:', 'Problems, most severe first:'));
  for (const f of r.findings.slice(0, max)) {
    out.push(`${f.id}. [${f.sev}] ${f.title} — ${where(f)} (${f.rule})`);
    const what = whatOf(f);
    if (what) out.push(`   ${t('Por qué', 'Why')}: ${what}`);
    if (f.fix?.length) out.push(`   ${t('Cómo arreglarlo', 'How to fix it')}: ${f.fix.join(' ')}`);
  }
  if (r.findings.length > max) out.push(t(`… y ${r.findings.length - max} más (usa --json para verlos todos).`, `… and ${r.findings.length - max} more (use --json to see them all).`));
  if (r.suppressed?.length) out.push('', t(`${r.suppressed.length} ignorado(s) con reposhield-ignore o .reposhield.json.`, `${r.suppressed.length} ignored with reposhield-ignore or .reposhield.json.`));
  if (r.aside?.length) out.push(t(`${r.aside.length} en pruebas, ejemplos o documentación (no cuentan en la nota).`, `${r.aside.length} in tests, examples or docs (not counted in the score).`));
  out.push('', serious(r) ? t('Quedan problemas críticos o altos.', 'Critical or high problems remain.') : t('No quedan problemas críticos ni altos.', 'No critical or high problems remain.'));
  return out.join('\n');
}

async function main(argv) {
  const opts = { osv: true }; let target = '.', json = false, sarif = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') json = true;
    else if (a === '--sarif') sarif = true;
    else if (a === '--no-osv') opts.osv = false;
    else if (a === '--types') opts.types = argv[++i];
    else if (a === '--lang') i++; // ya aplicado al cargar
    else if (a === '-h' || a === '--help') { console.log((await fs.readFile(fileURLToPath(import.meta.url), 'utf8')).split('\n').slice(1, 13).map((l) => l.replace(/^\/\/ ?/, '')).join('\n')); return 0; }
    else if (a.startsWith('-')) { console.error(`Unknown option: ${a}`); return 2; }
    else target = a;
  }
  try {
    const r = await check(target, opts);
    console.log(sarif ? JSON.stringify(toSarif(r), null, 2) : json ? JSON.stringify(r, null, 2) : formatReport(r));
    return serious(r) ? 1 : 0;
  } catch (e) {
    console.error(`${e.message}${e.hint ? `\n${e.hint}` : ''}`);
    return 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
