// Web Worker: hace todo el trabajo pesado fuera del hilo de la interfaz.
import { loadEngine } from './engine.js';
import { GitHubSource, parseRepoInput, parseTarget, repoLinks, ScanError } from './github.js';
import { LocalSource } from './local.js';
import { isManifest, isScannableManifest, parseManifests, checkDependencies } from './deps.js';
import { shouldFetch, isLargeCode, pathKind, STRONG_SECRET, scanFile, scanPaths, scanRepo, depFindings, summarize, detectProfile, filterByTypes, parseTypes } from './scanner.js';
import { SEVERITY } from './owasp.js';
import { applySuppressions, parseConfig, CONFIG_FILE } from './suppress.js';
import { setLang, t } from './i18n.js';

let enginePromise = null;
const engine = () => (enginePromise ||= loadEngine(new URL('../wasm/engine.wasm', import.meta.url)));

// Fuera de un worker (tools/check.mjs, en Node) no hay a quién avisar del progreso
const inWorker = typeof self !== 'undefined' && typeof self.postMessage === 'function';
const post = (type, data) => inWorker && self.postMessage({ type, ...data });
const progress = (step, pct, detail) => post('progress', { step, pct, detail });

if (inWorker) self.onmessage = async ({ data }) => {
  if (data.type !== 'scan') return;
  setLang(data.lang); // el informe se genera en el idioma de la interfaz
  const t0 = performance.now();
  try {
    const eng = await engine();
    const result = await scan(eng, data);
    result.meta.durationMs = Math.round(performance.now() - t0);
    result.meta.engine = eng.kind;
    post('done', { result });
  } catch (err) {
    post('error', { message: err.message || String(err), hint: err.hint || '', code: err.code || '' });
  }
};

export async function scan(eng, { input, token, local, source, options, site: given }) {
  let src, site = null, found = null;
  if (local) {
    progress('repo', 2, `${t('Leyendo la carpeta', 'Reading the folder')} ${local.path}`);
    src = source || new LocalSource(local); // source: la carpeta leída desde Node (tools/check.mjs)
  } else {
    let target = parseRepoInput(input);
    if (!target) {
      // Una web: se revisa la página y, si se encuentra su repositorio de GitHub, también su código
      if (!/^(https?:\/\/)?[\w-]+(\.[\w-]+)+/i.test(String(input).trim())) throw new ScanError(t('No reconozco esa dirección.', 'I do not recognize that address.'), t('Escribe la URL de un repositorio de GitHub (https://github.com/usuario/proyecto), "usuario/proyecto" o la dirección de una web.', 'Enter the URL of a GitHub repository (https://github.com/user/project), "user/project" or the address of a website.'));
      site = await readSite(input, given);
      progress('repo', 4, t(`Buscando el repositorio de ${site.u.host}…`, `Looking for the repository of ${site.u.host}…`));
      found = await repoOfSite(site, token);
      if (!found) return siteReport(eng, site, options);
      target = found.target;
    }
    progress('repo', 6, `${t('Conectando con GitHub', 'Connecting to GitHub')}: ${target.owner}/${target.repo}`);
    src = new GitHubSource(target, token);
    src.meta = target.meta; // ya pedida al buscar el repositorio de la web: una consulta menos
  }
  let info;
  try {
    info = await src.load();
  } catch (e) {
    // El repositorio que se dedujo de la web no se puede leer (privado, borrado, límite): queda la web
    if (!site?.html) throw e;
    return siteReport(eng, site, options, `${found.target.owner}/${found.target.repo}: ${e.message}`);
  }

  const all = info.files;
  // Lo que no se descarga a propósito (imágenes, documentación, librerías de terceros, minificados…) no es
  // un hueco del análisis; sí lo son el código que no cabe en el límite y el que es demasiado grande.
  const eligible = all.filter((f) => shouldFetch(f, isManifest)).sort((a, b) => scoreFile(a) - scoreFile(b));
  const maxFiles = options.maxFiles ?? 2000; // 0 = sin límite
  const toFetch = maxFiles > 0 ? eligible.slice(0, maxFiles) : eligible;
  const cappedFiles = eligible.length - toFetch.length;
  const bigFiles = all.filter((f) => isLargeCode(f, isManifest)).map((f) => f.path);
  // El archivo de configuración se descarga siempre (no cuenta para el límite)
  const cfgFile = all.find((f) => f.path === CONFIG_FILE);
  if (cfgFile && !toFetch.includes(cfgFile)) toFetch.unshift(cfgFile);
  const skipped = all.length - toFetch.length;
  progress('download', 5, t(`${toFetch.length} archivos para analizar (de ${all.length})`, `${toFetch.length} files to scan (out of ${all.length})`));

  // Descarga concurrente
  const texts = new Map();
  let done = 0, failed = 0, i = 0;
  await Promise.all(Array.from({ length: 10 }, async () => {
    while (i < toFetch.length) {
      const f = toFetch[i++];
      try {
        const t = await src.fetchText(f.path);
        if (!t.slice(0, 2000).includes('\u0000')) texts.set(f.path, t);
      } catch { failed++; }
      done++;
      if (done % 5 === 0 || done === toFetch.length) progress('download', 5 + Math.round((done / toFetch.length) * 55), `${done} / ${toFetch.length} · ${f.path}`);
    }
  }));

  // Análisis de código (WASM + reglas)
  progress('analyze', 62, t('Analizando el código…', 'Analyzing the code…'));
  const findings = [...scanPaths(all.map((f) => f.path), texts)];
  let n = 0;
  const langs = {};
  let lines = 0;
  for (const [path, text] of texts) {
    if (isManifest(path) && !isScannableManifest(path)) continue; // archivos de bloqueo: solo dependencias
    findings.push(...scanFile(eng, path, text, options));
    lines += eng.lineIndex(text).length + 1;
    const ext = path.includes('.') ? path.split('.').pop().toLowerCase() : path;
    langs[ext] = (langs[ext] || 0) + 1;
    if (++n % 25 === 0) progress('analyze', 62 + Math.round((n / texts.size) * 20), path);
  }
  findings.push(...scanRepo(all.map((f) => f.path), texts));

  // Dependencias
  const manifests = [...texts].filter(([p]) => isManifest(p)).map(([path, text]) => ({ path, text }));
  const deps = parseManifests(manifests);
  let depsError = null;
  // Sin OSV no sale nada del equipo: los nombres de librerías privadas pueden ser información sensible
  const depsSkipped = deps.length > 0 && options.osv === false;
  if (deps.length && !depsSkipped) {
    progress('deps', 84, t(`Consultando ${deps.length} dependencias en OSV.dev…`, `Looking up ${deps.length} dependencies on OSV.dev…`));
    try {
      const res = await checkDependencies(deps, (a, b) => progress('deps', 84 + Math.round((a / b) * 8), `${a} / ${b} dependencias`));
      findings.push(...depFindings(res));
    } catch (e) {
      depsError = t('No se pudo consultar la base de datos de vulnerabilidades (OSV.dev). Las dependencias no se han revisado.', 'The vulnerability database (OSV.dev) could not be reached. The dependencies were not checked.');
    }
  }

  if (site) findings.push(...(await siteChecks(eng, site, options, false)).findings); // su código ya se revisa en el repositorio

  progress('report', 96, t('Generando informe…', 'Building the report…'));
  // Solo las reglas del tipo de proyecto indicado (si no se indicó, el detectado por sus archivos)
  const profile = detectProfile(all.map((f) => f.path), texts);
  // Si se escribió una web, el proyecto es al menos una web, aunque su código parezca otra cosa
  const types = parseTypes(options.types) || (site && !profile.types.includes('web') ? ['web', ...profile.types] : profile.types);
  const config = parseConfig(texts.get(CONFIG_FILE));
  // Lo encontrado en pruebas, ejemplos y documentación se muestra aparte y no cuenta para la nota,
  // salvo los secretos con formato reconocible (una clave real filtrada lo es esté donde esté)
  const isAside = (f) => !options.includeTests && f.where && !STRONG_SECRET.has(f.rule);
  const untracked = new Set(all.filter((f) => f.untracked).map((f) => f.path));
  const build = (types, typesAuto) => {
    // Copias: finalize numera y completa cada hallazgo, y puede haber dos informes
    const { active, suppressed } = applySuppressions(filterByTypes(findings, types).map((f) => ({ ...f })), texts, config);
    for (const f of [...active, ...suppressed]) { f.where = isUrl(f.file) ? null : pathKind(f.file); markUncommitted(f, untracked); }
    return finalize(active.filter((f) => !isAside(f)), suppressed, { ...meta, types, typesAuto },
      (f) => (isUrl(f.file) ? f.file : f.file ? src.blobUrl(f.file, f.line) : null), active.filter(isAside));
  };
  const meta = {
    kind: local ? 'local' : 'github',
    target: info.fullName,
    url: info.htmlUrl,
    path: local?.path,
    git: local ? info.git : undefined,
    description: info.description,
    branch: info.branch,
    sha: info.sha,
    commitDate: info.commitDate,
    subPath: info.subPath,
    private: info.private,
    language: info.language,
    totalFiles: all.length,
    scannedFiles: texts.size,
    skippedFiles: skipped,
    cappedFiles,
    maxFiles,
    bigFiles: bigFiles.slice(0, 20),
    bigCount: bigFiles.length,
    failedFiles: failed,
    truncated: info.truncated,
    lines,
    langs,
    deps: deps.length,
    depsError,
    depsSkipped,
    configFile: texts.has(CONFIG_FILE) ? CONFIG_FILE : null,
    configError: config.error,
    profile,
    includeTests: !!options.includeTests,
    site: site ? { url: site.u.href, read: site.html !== null, via: found.via } : undefined,
  };
  const auto = !parseTypes(options.types);
  // Si el código muestra tipos que no se marcaron (p. ej. una API), se añaden: un solo análisis
  // cubre todo el proyecto. Se prepara también el informe con solo lo marcado, para poder
  // quitarlos desde el aviso sin volver a descargar nada de GitHub. exactTypes: solo lo marcado.
  const added = auto || options.exactTypes ? [] : profile.types.filter((t) => !types.includes(t));
  if (!added.length) return build(types, auto);
  const result = build(['web', 'api', 'mobile'].filter((t) => types.includes(t) || added.includes(t)), false);
  result.meta.addedTypes = added;
  result.alt = build(types, false);
  return result;
}

// Carpeta local: un secreto en un archivo que aún no está en ningún commit no ha llegado al historial
// ni a GitHub. Basta con quitarlo antes de hacer commit; revocarlo solo si ha salido por otra vía.
const UNCOMMITTED_FIX = () => ({
  secret: t(['Quitar el valor del archivo antes de hacer commit y leerlo de una variable de entorno o de un gestor de secretos.',
    'Si es una clave real y ya ha salido del equipo por otra vía (un chat, otro repositorio, una copia), revocarla igualmente y generar otra.'],
  ['Remove the value from the file before committing and read it from an environment variable or a secrets manager.',
    'If it is a real key and it has already left the computer some other way (a chat, another repository, a copy), revoke it anyway and generate another one.']),
  file: t(['Añadir el archivo a .gitignore antes de hacer commit, para que «git add .» no lo suba.',
    'Si contiene claves o datos reales que ya han salido del equipo por otra vía, tratarlos como expuestos: revocar las claves y generar otras.'],
  ['Add the file to .gitignore before committing, so that “git add .” does not push it.',
    'If it contains real keys or data that have already left the computer some other way, treat them as exposed: revoke the keys and generate new ones.']),
});
function markUncommitted(f, untracked) {
  const kind = f.rule.split('-')[0];
  if (!UNCOMMITTED_FIX()[kind] || !untracked.has(f.file)) return;
  f.uncommitted = true;
  // Los dudosos (un valor aleatorio, un .env con valores de ejemplo) conservan su «compruébalo primero»
  if (f.rule !== 'secret-entropy' && f.sev !== 'low') f.fix = UNCOMMITTED_FIX()[kind];
}

// Prioriza manifiestos, configuración y código de servidor si hay que recortar.
function scoreFile(f) {
  if (isManifest(f.path)) return 0;
  if (/\.github\/workflows|dockerfile|\.env|config|settings/i.test(f.path)) return 1;
  if (/(^|\/)(tests?|spec|docs?|examples?)\//i.test(f.path)) return 3;
  return 2;
}

const isUrl = (file) => /^https?:\/\//.test(file || '');

const bySeverity = (a, b) => SEVERITY[a.sev].order - SEVERITY[b.sev].order || a.cat.localeCompare(b.cat) || String(a.file).localeCompare(String(b.file)) || (a.line || 0) - (b.line || 0);

/** Ordena y numera; los ignorados no cuentan en la puntuación. */
function finalize(findings, suppressed, meta, urlOf, aside = []) {
  findings.sort(bySeverity);
  suppressed.sort(bySeverity);
  aside.sort(bySeverity);
  findings.forEach((f, idx) => { f.id = idx + 1; f.url = urlOf(f); });
  for (const f of [...suppressed, ...aside]) f.url = urlOf(f);
  return { meta: { ...meta, scannedAt: new Date().toISOString() }, findings, suppressed, aside, summary: summarize(findings) };
}

// ───── Webs publicadas ─────
/** Lee la página. La app de escritorio la lee ella misma (given) porque su CSP no deja conectar con otras webs. */
async function readSite(input, given) {
  let url = String(input).trim();
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  const u = new URL(url);
  progress('repo', 2, `${t('Conectando con', 'Connecting to')} ${u.host}…`);
  if (given) return { u, html: typeof given.html === 'string' ? given.html : null, finalUrl: given.finalUrl || u.href };
  // GitHub Pages redirige /repo a /repo/ sin la cabecera CORS: si falla, se prueba con la barra final
  const tries = /\/$|\.\w+$/.test(u.pathname) ? [u.href] : [u.href, `${u.origin}${u.pathname}/${u.search}`];
  for (const href of tries) {
    try {
      const r = await fetch(href, { redirect: 'follow' });
      return { u, html: r.ok ? await r.text() : null, finalUrl: r.url || href };
    } catch { /* CORS: la web no deja que otra la lea */ }
  }
  return { u, html: null, finalUrl: u.href };
}

const bareHost = (h) => h.toLowerCase().replace(/^www\./, '');
/**
 * Repositorio de una web: el de GitHub Pages (usuario.github.io/repo); si no, uno enlazado en la página
 * cuyo campo «Website» en GitHub apunta a esta web; si no, el único repositorio enlazado (sin confirmar).
 */
async function repoOfSite(site, token) {
  const pages = parseTarget(site.finalUrl) || parseTarget(site.u.href);
  if (pages) return { target: pages, via: 'pages' };
  const links = repoLinks(site.html);
  for (const c of links.slice(0, 3)) {
    try {
      c.meta = await new GitHubSource(c, token).api(`/repos/${c.owner}/${c.repo}`); // se reutiliza al analizarlo
      const { homepage } = c.meta;
      const home = homepage && new URL(/^https?:\/\//i.test(homepage) ? homepage : `https://${homepage}`).host;
      if (home && [site.u.host, new URL(site.finalUrl).host].some((h) => bareHost(h) === bareHost(home))) return { target: c, via: 'homepage' };
    } catch { /* no existe, es privado o se agotó el límite: se prueba el siguiente */ }
  }
  return links.length === 1 ? { target: links[0], via: 'link' } : null;
}

/** Lo que se puede revisar desde fuera: HTTPS, el HTML de la página y las librerías que carga de un CDN. */
async function siteChecks(eng, site, options, withCode = true) {
  const { u, html } = site;
  const findings = [];
  const deps = [];
  if (u.protocol === 'http:') {
    findings.push({ rule: 'web-no-https', cat: 'A04', sev: 'high', conf: 'high', file: u.href, line: null, test: false,
      title: t('Tráfico sin cifrar: la web no usa HTTPS', 'Unencrypted traffic: the website does not use HTTPS'),
      what: t('La web no utiliza HTTPS: su dirección empieza por http, sin la «s». Afecta a todo lo que se envía, como contraseñas, formularios o cookies.', 'The website does not use HTTPS: its address starts with http, without the “s”. This affects everything sent, such as passwords, forms or cookies.'),
      fix: t(['Activar HTTPS con un certificado gratuito, como los de Let’s Encrypt, o desde el proveedor de alojamiento.', 'Redirigir siempre la versión sin cifrar a la cifrada y activar HSTS.'],
        ['Turn on HTTPS with a free certificate, such as Let’s Encrypt’s, or through the hosting provider.', 'Always redirect the unencrypted version to the encrypted one and turn on HSTS.']) });
  }

  if (u.protocol === 'http:' && new URL(site.finalUrl).protocol === 'https:') findings[0].sev = 'medium'; // redirige a https
  if (html === null) return { findings, deps };

  progress('analyze', 50, t('Analizando el HTML de la página…', 'Analyzing the page HTML…'));
  if (withCode) findings.push(...scanFile(eng, 'index.html', html).map((f) => ({ ...f, file: u.href })));

  const mixed = [...html.matchAll(/<(script|link|iframe|img)\b[^>]*\b(src|href)\s*=\s*["']http:\/\/[^"']+/gi)].length;
  if (u.protocol === 'https:' && mixed) {
    findings.push({ rule: 'web-mixed', cat: 'A04', sev: 'medium', conf: 'high', file: u.href, line: null, test: false,
      title: t(`Contenido mixto: ${mixed} recurso(s) cargados por http://`, `Mixed content: ${mixed} resource(s) loaded over http://`),
      what: t('La página usa conexión cifrada, pero carga scripts, estilos o imágenes por una conexión sin cifrar (contenido mixto). Esos archivos pueden cambiarse por el camino.', 'The page uses an encrypted connection, but loads scripts, styles or images over an unencrypted one (mixed content). Those files can be changed on the way.'),
      fix: t(['Cambiar esas direcciones para que usen https, o servir esos archivos desde el propio dominio.'], ['Change those addresses to use https, or serve those files from the site’s own domain.']) });
  }
  if (/<form\b[^>]*action\s*=\s*["']http:\/\//i.test(html)) {
    findings.push({ rule: 'web-form-http', cat: 'A04', sev: 'high', conf: 'high', file: u.href, line: null, test: false,
      title: t('Tráfico sin cifrar: formulario enviado por http://', 'Unencrypted traffic: form submitted over http://'),
      what: t('Un formulario envía la información a una dirección sin cifrar (http). Los datos, contraseñas incluidas, viajan tal cual.', 'A form sends its data to an unencrypted address (http). The data, passwords included, travels as-is.'),
      fix: t(['Hacer que el formulario envíe los datos a una dirección https.'], ['Make the form send its data to an https address.']) });
  }
  if (!/http-equiv\s*=\s*["']Content-Security-Policy/i.test(html)) {
    findings.push({ rule: 'web-csp-unknown', cat: 'A02', sev: 'info', conf: 'low', file: u.href, line: null, test: false,
      title: t('Política de seguridad de contenido (CSP) sin confirmar', 'Content Security Policy (CSP) not confirmed'),
      what: t('No hemos podido confirmar que la web tenga una política de seguridad de contenido (CSP), que limita qué programas puede ejecutar la página y reduce mucho el impacto de un XSS. No aparece en el HTML, aunque podría estar en las cabeceras del servidor, que el navegador no deja leer desde aquí.',
        'We could not confirm that the website has a Content Security Policy (CSP), which limits which programs the page may run and greatly reduces the impact of XSS. It does not appear in the HTML, although it could be in the server headers, which the browser does not let us read from here.'),
      fix: t(['Comprobar las cabeceras de la web con una herramienta como securityheaders.com.', 'Si no hay CSP, empezar con una en modo de solo informe e ir ajustándola hasta poder activarla.'],
        ['Check the website’s headers with a tool such as securityheaders.com.', 'If there is no CSP, start with one in report-only mode and adjust it until it can be enforced.']) });
  }

  // Librerías detectadas por la URL del CDN
  for (const m of html.matchAll(/(?:\/npm\/|unpkg\.com\/|\/ajax\/libs\/)(@?[\w.-]+(?:\/[\w.-]+)?)[@/](\d+\.\d+\.\d+)/g)) {
    deps.push({ ecosystem: 'npm', name: m[1].replace(/\/$/, ''), version: m[2], source: u.href });
  }
  for (const m of html.matchAll(/\b(jquery|bootstrap|angular|lodash|moment|handlebars|vue|react)[.-](\d+\.\d+\.\d+)(\.min)?\.js/gi)) {
    deps.push({ ecosystem: 'npm', name: m[1].toLowerCase(), version: m[2], source: u.href });
  }
  if (deps.length && options.osv !== false) {
    progress('deps', 75, t(`Consultando ${deps.length} librerías en OSV.dev…`, `Looking up ${deps.length} libraries on OSV.dev…`));
    try { findings.push(...depFindings(await checkDependencies(deps))); } catch { /* sin conexión con OSV */ }
  }

  return { findings, deps };
}

/** Informe de solo la web (no se encontró su repositorio, o no se pudo leer). */
async function siteReport(eng, site, options, repoError) {
  const { u, html } = site;
  if (html === null) {
    throw new ScanError(t(`No se pudo leer ${u.host} ni encontrar su repositorio de GitHub.`, `${u.host} could not be read and its GitHub repository was not found.`),
      t('Por seguridad, los navegadores impiden que una web lea otra (política CORS). La app de escritorio sí puede leerla (https://github.com/m00nl1ght212/RepoShield/releases/latest). También puedes introducir directamente el repositorio de GitHub del proyecto.',
        'For security, browsers stop one website from reading another (CORS policy). The desktop app can read it (https://github.com/m00nl1ght212/RepoShield/releases/latest). You can also enter the project’s GitHub repository directly.'));
  }
  const { findings, deps } = await siteChecks(eng, site, options);
  progress('report', 96, t('Generando informe…', 'Building the report…'));
  const { active, suppressed } = applySuppressions(findings, new Map([[u.href, html]]));
  return finalize(active, suppressed, {
    kind: 'web', types: ['web'], target: u.host, url: u.href, totalFiles: 1, scannedFiles: 1, skippedFiles: 0, failedFiles: 0, lines: html.split('\n').length, langs: { html: 1 }, deps: deps.length,
    limited: true, repoError,
  }, (f) => (isUrl(f.file) ? f.file : null));
}
