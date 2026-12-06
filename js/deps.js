// Extracción de dependencias de los manifiestos y consulta a OSV.dev
// (base de datos abierta de vulnerabilidades de Google / OpenSSF).

import { t } from './i18n.js';
const OSV = 'https://api.osv.dev/v1';
const MAX_DETAILS = 120;

const MANIFEST = new RegExp('(^|/)(' + [
  // JavaScript, Python, PHP, Go, Ruby, Rust
  'package\\.json', 'package-lock\\.json', 'npm-shrinkwrap\\.json', 'yarn\\.lock', 'requirements[\\w.-]*\\.txt', 'Pipfile\\.lock', 'poetry\\.lock',
  'composer\\.lock', 'go\\.mod', 'Gemfile\\.lock', 'Cargo\\.lock',
  // Java / Kotlin / Android (Maven y Gradle)
  'pom\\.xml', 'build\\.gradle(\\.kts)?', 'gradle\\.lockfile', 'libs\\.versions\\.toml',
  // .NET (NuGet)
  'packages\\.lock\\.json', '[^/]+\\.csproj', 'packages\\.config', 'Directory\\.Packages\\.props',
  // Flutter / Dart y Swift
  'pubspec\\.lock', 'Package\\.resolved',
].join('|') + ')$');

/** Devuelve true si el archivo es un manifiesto de dependencias que sabemos leer. */
export function isManifest(path) {
  return MANIFEST.test(path);
}

/**
 * Manifiestos escritos a mano que además contienen configuración (p. ej. minifyEnabled en
 * build.gradle): también pasan por las reglas de código. Los archivos de bloqueo, no.
 */
export function isScannableManifest(path) {
  return /(^|\/)(package\.json|pom\.xml|build\.gradle(\.kts)?|[^/]+\.csproj|Directory\.Packages\.props)$/.test(path);
}

const xmlText = (block, tag) => block.match(new RegExp(`<${tag}>\\s*([^<]+?)\\s*</${tag}>`))?.[1];
const xmlAttr = (tag, name) => tag.match(new RegExp(`\\b${name}\\s*=\\s*["']([^"']+)["']`, 'i'))?.[1];

/** Swift: "https://github.com/vapor/vapor.git" → "github.com/vapor/vapor" (formato de OSV). */
export function swiftName(url) {
  return String(url || '').trim()
    .replace(/^git@([^:]+):/, '$1/')
    .replace(/^[a-z+]+:\/\//i, '')
    .replace(/^www\./, '')
    .replace(/\.git$/, '')
    .replace(/\/+$/, '');
}

/** Nombre legible del ecosistema (OSV usa "SwiftURL", "Pub"…). */
const ECOSYSTEM_LABEL = { SwiftURL: 'Swift', Pub: 'Pub (Flutter/Dart)', 'crates.io': 'Rust (crates.io)', Packagist: 'Packagist (PHP)', RubyGems: 'RubyGems (Ruby)' };
export const ecosystemLabel = (e) => ECOSYSTEM_LABEL[e] || e;

/** Lee todas las dependencias {name, version, ecosystem, source} de los manifiestos. */
export function parseManifests(files) {
  const out = new Map();
  const add = (ecosystem, name, version, source, isDirect = null, extra = {}) => {
    if (!name || !version || name === '__metadata') return;
    version = String(version).trim().replace(/^[v=]+/, '');
    if (!/^\d+(\.\d+)*([-.+][\w.-]+)?$/.test(version)) return;
    const k = `${ecosystem}|${name}|${version}`;
    const direct = isDirect ?? (ecosystem === 'npm' ? npmDirect.has(name) : /requirements|go\.mod/.test(source) ? true : null);
    if (!out.has(k)) out.set(k, { ecosystem, name, version, source, direct, ...extra });
    else if (direct === true) out.get(k).direct = true;
  };
  // Nombres declarados en package.json: permiten distinguir dependencias directas de indirectas
  const npmDirect = new Set();
  for (const f of files) {
    if (!/(^|\/)package\.json$/.test(f.path)) continue;
    try {
      const j = JSON.parse(f.text);
      for (const d of [j.dependencies, j.devDependencies, j.optionalDependencies, j.peerDependencies]) Object.keys(d || {}).forEach((n) => npmDirect.add(n));
    } catch { /* ignorar */ }
  }
  // Catálogo de versiones de Gradle (gradle/libs.versions.toml)
  for (const f of files.filter((x) => /(^|\/)libs\.versions\.toml$/.test(x.path))) {
    const versions = new Map();
    let section = '';
    for (const line of f.text.split('\n')) {
      const sec = line.match(/^\s*\[([\w.-]+)\]/);
      if (sec) { section = sec[1]; continue; }
      if (section === 'versions') {
        const m = line.match(/^\s*([\w.-]+)\s*=\s*"([^"]+)"/);
        if (m) versions.set(m[1], m[2]);
      }
    }
    section = '';
    for (const line of f.text.split('\n')) {
      const sec = line.match(/^\s*\[([\w.-]+)\]/);
      if (sec) { section = sec[1]; continue; }
      if (section !== 'libraries') continue;
      const short = line.match(/^\s*[\w.-]+\s*=\s*"([\w.-]+:[\w.-]+):([^"]+)"/);
      if (short) { add('Maven', short[1], short[2], f.path, true); continue; }
      const mod = line.match(/module\s*=\s*"([\w.-]+:[\w.-]+)"/) || line.match(/group\s*=\s*"([\w.-]+)"\s*,\s*name\s*=\s*"([\w.-]+)"/);
      const name = mod && (mod[2] ? `${mod[1]}:${mod[2]}` : mod[1]);
      const ver = line.match(/version\.ref\s*=\s*"([\w.-]+)"/)?.[1];
      const lit = line.match(/version\s*=\s*"([^"]+)"/)?.[1];
      if (name) add('Maven', name, ver ? versions.get(ver) : lit, f.path, true);
    }
  }

  const byDir = new Map();
  for (const f of files) {
    const dir = f.path.includes('/') ? f.path.slice(0, f.path.lastIndexOf('/')) : '';
    if (!byDir.has(dir)) byDir.set(dir, []);
    byDir.get(dir).push(f);
  }

  for (const [, group] of byDir) {
    const names = new Set(group.map((f) => f.path.split('/').pop()));
    const hasNpmLock = names.has('package-lock.json') || names.has('npm-shrinkwrap.json') || names.has('yarn.lock');
    const hasGradleLock = names.has('gradle.lockfile');
    const hasNugetLock = names.has('packages.lock.json');
    for (const f of group) {
      const base = f.path.split('/').pop();
      try {
        if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
          const j = JSON.parse(f.text);
          if (j.packages) {
            for (const [key, v] of Object.entries(j.packages)) {
              if (!key || v.link) continue;
              add('npm', v.name || key.slice(key.lastIndexOf('node_modules/') + 13), v.version, f.path);
            }
          } else if (j.dependencies) {
            const walk = (deps) => {
              for (const [n, v] of Object.entries(deps)) {
                add('npm', n, v.version, f.path);
                if (v.dependencies) walk(v.dependencies);
              }
            };
            walk(j.dependencies);
          }
        } else if (base === 'yarn.lock') {
          let names2 = [];
          for (const line of f.text.split('\n')) {
            if (/^\S/.test(line) && !line.startsWith('#')) {
              names2 = line.replace(/:$/, '').split(',').map((s) => {
                s = s.trim().replace(/^"|"$/g, '');
                const at = s.lastIndexOf('@');
                return at > 0 ? s.slice(0, at) : s;
              });
            } else {
              const m = line.match(/^\s+version:?\s+"?([^"\s]+)"?/);
              if (m && names2.length) { add('npm', names2[0], m[1], f.path); names2 = []; }
            }
          }
        } else if (base === 'package.json' && !hasNpmLock) {
          const j = JSON.parse(f.text);
          for (const deps of [j.dependencies, j.devDependencies]) {
            for (const [n, v] of Object.entries(deps || {})) {
              // Sin archivo de bloqueo, "^1.2.3" instala la última 1.x: se guarda el rango para saber
              // si una versión arreglada ya entra en él
              const m = String(v).match(/^([\^~]?)(\d+\.\d+\.\d+[\w.-]*)$/);
              if (m) add('npm', n, m[2], f.path, null, m[1] ? { range: m[1] } : {});
            }
          }
        } else if (/^requirements[\w.-]*\.txt$/.test(base)) {
          for (const line of f.text.split('\n')) {
            const m = line.match(/^\s*([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*==\s*([\w.]+)/);
            if (m) add('PyPI', m[1].toLowerCase(), m[3], f.path);
          }
        } else if (base === 'Pipfile.lock') {
          const j = JSON.parse(f.text);
          for (const sec of [j.default, j.develop]) {
            for (const [n, v] of Object.entries(sec || {})) add('PyPI', n.toLowerCase(), (v.version || '').replace(/^==/, ''), f.path);
          }
        } else if (base === 'poetry.lock' || base === 'Cargo.lock') {
          const eco = base === 'poetry.lock' ? 'PyPI' : 'crates.io';
          for (const block of f.text.split(/\n\[\[package\]\]\n/)) {
            const n = block.match(/^name\s*=\s*"([^"]+)"/m);
            const v = block.match(/^version\s*=\s*"([^"]+)"/m);
            if (n && v) add(eco, eco === 'PyPI' ? n[1].toLowerCase() : n[1], v[1], f.path);
          }
        } else if (base === 'composer.lock') {
          const j = JSON.parse(f.text);
          for (const p of [...(j.packages || []), ...(j['packages-dev'] || [])]) add('Packagist', p.name, p.version, f.path);
        } else if (base === 'go.mod') {
          const body = f.text.replace(/\/\/[^\n]*/g, '');
          for (const m of body.matchAll(/^\s*(?:require\s+)?([\w.-]+\.[\w.-]+\/[^\s]+)\s+(v[\w.+-]+)/gm)) add('Go', m[1], m[2], f.path);
        } else if (base === 'pom.xml') {
          // Maven: <dependency> con versión literal o ${propiedad} definida en <properties>
          const props = new Map();
          const propsBlock = f.text.match(/<properties>([\s\S]*?)<\/properties>/)?.[1] || '';
          for (const m of propsBlock.matchAll(/<([\w.-]+)>\s*([^<]+?)\s*<\/\1>/g)) props.set(m[1], m[2]);
          const parentVer = xmlText(f.text.match(/<parent>([\s\S]*?)<\/parent>/)?.[1] || '', 'version');
          const projVer = xmlText(f.text.replace(/<parent>[\s\S]*?<\/parent>/, '').replace(/<dependencies>[\s\S]*/, ''), 'version') || parentVer;
          const resolve = (v) => String(v || '').replace(/\$\{([^}]+)\}/g, (_, k) => (k === 'project.version' ? projVer : props.get(k)) ?? '');
          for (const m of f.text.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
            const g = xmlText(m[1], 'groupId'), a = xmlText(m[1], 'artifactId'), v = resolve(xmlText(m[1], 'version'));
            if (g && a) add('Maven', `${resolve(g)}:${a}`, v, f.path, true);
          }
        } else if (/^build\.gradle(\.kts)?$/.test(base) && !hasGradleLock) {
          // Gradle: implementation 'grupo:artefacto:versión' (o con paréntesis en Kotlin DSL)
          const body = f.text.replace(/\/\/[^\n]*/g, '');
          for (const m of body.matchAll(/\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|androidTestImplementation|kapt|ksp|annotationProcessor|classpath|compile)\s*\(?\s*["']([\w.-]+):([\w.-]+):([^"'@:$]+)["']/g)) {
            add('Maven', `${m[1]}:${m[2]}`, m[3], f.path, true);
          }
        } else if (base === 'gradle.lockfile') {
          for (const m of f.text.matchAll(/^([\w.-]+):([\w.-]+):([^=\s]+)=/gm)) add('Maven', `${m[1]}:${m[2]}`, m[3], f.path);
        } else if (base === 'packages.lock.json') {
          const j = JSON.parse(f.text);
          for (const fw of Object.values(j.dependencies || {})) {
            for (const [n, v] of Object.entries(fw || {})) {
              if (v.type === 'Project') continue;
              add('NuGet', n, v.resolved, f.path, v.type === 'Direct' ? true : v.type === 'Transitive' ? false : null);
            }
          }
        } else if ((/\.csproj$/.test(base) || base === 'packages.config' || base === 'Directory.Packages.props') && !hasNugetLock) {
          // <PackageReference Include="X" Version="1.2.3" />, <package id="X" version="1.2.3" />, <PackageVersion …>
          for (const m of f.text.matchAll(/<(PackageReference|PackageVersion|package)\b([^>]*?)(\/>|>([\s\S]*?)<\/\1>)/gi)) {
            const name = xmlAttr(m[2], 'Include') || xmlAttr(m[2], 'id');
            const ver = xmlAttr(m[2], 'Version') || (m[4] && xmlText(m[4], 'Version'));
            add('NuGet', name, String(ver || '').replace(/^\[([^,\]]+)\]$/, '$1'), f.path, true);
          }
        } else if (base === 'pubspec.lock') {
          // packages:\n  nombre:\n    dependency: "direct main"\n    …\n    version: "1.2.3"
          for (const block of f.text.split(/\n(?=  [\w-]+:\s*$)/m)) {
            const name = block.match(/^ {2}([\w-]+):\s*$/m)?.[1];
            const ver = block.match(/^ {4}version:\s*"?([^"\s]+)"?/m)?.[1];
            const dep = block.match(/^ {4}dependency:\s*"?([^"\n]+)"?/m)?.[1] || '';
            if (/^ {4}source:\s*(sdk|path|git)\b/m.test(block)) continue; // no vienen de pub.dev
            add('Pub', name, ver, f.path, dep.startsWith('direct') ? true : dep === 'transitive' ? false : null);
          }
        } else if (base === 'Package.resolved') {
          const j = JSON.parse(f.text);
          for (const pin of j.pins || j.object?.pins || []) {
            add('SwiftURL', swiftName(pin.location || pin.repositoryURL), pin.state?.version, f.path);
          }
        } else if (base === 'Gemfile.lock') {
          let inSpecs = false;
          for (const line of f.text.split('\n')) {
            if (/^\s{2}specs:/.test(line)) { inSpecs = true; continue; }
            if (/^\S/.test(line)) inSpecs = false;
            const m = inSpecs && line.match(/^ {4}([\w.-]+) \(([\w.]+)(-[\w-]+)?\)$/);
            if (m) add('RubyGems', m[1], m[2], f.path);
          }
        }
      } catch {
        // manifiesto mal formado: se ignora
      }
    }
  }
  return [...out.values()];
}

async function postJSON(url, body) {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error(`OSV ${r.status}`);
  return r.json();
}

function severityOf(vuln) {
  const s = (vuln.database_specific?.severity || '').toUpperCase();
  if (s === 'CRITICAL') return 'critical';
  if (s === 'HIGH') return 'high';
  if (s === 'MODERATE' || s === 'MEDIUM') return 'medium';
  if (s === 'LOW') return 'low';
  // Sin clasificación explícita: estimación por puntuación CVSS si existe
  for (const sv of vuln.severity || []) {
    const num = parseFloat(sv.score);
    if (!Number.isNaN(num) && num <= 10) return num >= 9 ? 'critical' : num >= 7 ? 'high' : num >= 4 ? 'medium' : 'low';
    const v = String(sv.score);
    if (/CVSS:3/.test(v)) {
      const hi = (k) => new RegExp(`${k}:H`).test(v);
      const net = /AV:N/.test(v);
      const n = [hi('C'), hi('I'), hi('A')].filter(Boolean).length;
      if (net && n >= 2 && /PR:N/.test(v)) return 'critical';
      if (n >= 1) return 'high';
      return 'medium';
    }
  }
  return 'medium';
}

function fixedVersion(vuln, dep) {
  const fixes = [];
  for (const a of vuln.affected || []) {
    if (a.package?.name?.toLowerCase() !== dep.name.toLowerCase()) continue;
    for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) fixes.push(e.fixed);
  }
  return fixes.sort(cmpVersion).find((f) => cmpVersion(f, dep.version) > 0) || fixes.pop() || null;
}

function cmpVersion(a, b) {
  const pa = String(a).replace(/^v/, '').split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = String(b).replace(/^v/, '').split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

/**
 * Consulta OSV en lotes y devuelve una lista por paquete:
 * { dep, vulns: [{id, summary, severity, aliases, fixed, url}] }
 */
export async function checkDependencies(deps, onProgress = () => {}) {
  const hits = [];
  for (let i = 0; i < deps.length; i += 500) {
    const chunk = deps.slice(i, i + 500);
    const res = await postJSON(`${OSV}/querybatch`, {
      queries: chunk.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })),
    });
    res.results.forEach((r, j) => { if (r.vulns?.length) hits.push({ dep: chunk[j], ids: r.vulns.map((v) => v.id) }); });
    onProgress(Math.min(deps.length, i + 500), deps.length);
  }

  // Detalles de cada vulnerabilidad (limitado para no abusar del servicio)
  const ids = [...new Set(hits.flatMap((h) => h.ids))].slice(0, MAX_DETAILS);
  const details = new Map();
  let k = 0;
  await Promise.all(Array.from({ length: 6 }, async () => {
    while (k < ids.length) {
      const id = ids[k++];
      try {
        const r = await fetch(`${OSV}/vulns/${encodeURIComponent(id)}`);
        if (r.ok) details.set(id, await r.json());
      } catch { /* se ignora */ }
    }
  }));

  return hits.map(({ dep, ids: vIds }) => {
    // Agrupar alias (GHSA y PYSEC/CVE que describen el mismo fallo)
    const seen = new Set();
    const vulns = [];
    for (const id of vIds) {
      if (seen.has(id)) continue;
      const v = details.get(id);
      (v?.aliases || []).forEach((a) => seen.add(a));
      seen.add(id);
      vulns.push({
        id,
        summary: v?.summary || (v?.details || '').split('\n')[0].slice(0, 200) || t('Vulnerabilidad conocida', 'Known vulnerability'),
        severity: v ? severityOf(v) : 'medium',
        aliases: (v?.aliases || []).filter((a) => a.startsWith('CVE-')),
        fixed: v ? fixedVersion(v, dep) : null,
        url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
      });
    }
    return { dep, vulns };
  });
}

export { cmpVersion };
