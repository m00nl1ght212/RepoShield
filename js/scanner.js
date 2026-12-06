// Lógica de análisis independiente del origen de los archivos.
import { RULES, FILE_RULES, LANGS } from './rules.js';
import { SEVERITY, SEV_KEYS, STD_KEYS, classify } from './owasp.js';
import { lineOf } from './engine.js';
import { ecosystemLabel } from './deps.js';
import { lang, t } from './i18n.js';
import { RULES_EN } from './en/rules.js';

/** Título, explicación y pasos de una regla en el idioma del análisis. */
const textOf = (r) => { const { title, what, fix } = (lang === 'en' && RULES_EN[r.id]) || r; return { title, what, fix }; };

const SKIP_DIR = /(^|\/)(node_modules|vendor|bower_components|\.git|dist|build|out|target|coverage|\.next|\.nuxt|\.svelte-kit|\.cache|__pycache__|\.venv|venv|site-packages|third[_-]party|\.idea|\.vscode|Pods|DerivedData|\.gradle|\.terraform|\.yarn|jspm_packages|wwwroot\/lib)\//i;
const SKIP_FILE = /\.(min|bundle|chunk|prod)\.(js|css)$|\.map$|-lock\.(json|ya?ml)$|\.lock$|\.lockb$|(^|\/)(package-lock|npm-shrinkwrap|composer|Pipfile)\.(json|lock)$|\.snap$|\.svg$/i;
const TEST_PATH = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|mocks?|__mocks__|testdata|e2e|cypress)\/|\.(test|spec|stories)\.\w+$|_test\.(go|py|rb)$|(^|\/)test_[^/]+\.py$|(^|\/)conftest\.py$/i;
const EXAMPLE_PATH = /(^|\/)(examples?|samples?|demos?|tutorials?|benchmarks?|playground)\//i;
const DOCS_PATH = /(^|\/)(docs?|documentation|docs_src)\//i;
const I18N_PATH = /(^|\/)(locales?|i18n|lang|translations?|messages)\//i;

/**
 * ¿Es código de pruebas, de ejemplo o de documentación? Lo que se encuentra ahí se muestra
 * aparte y no cuenta para la nota (salvo que se pida contarlo). null = código del proyecto.
 */
export function pathKind(path) {
  if (!path) return null;
  if (TEST_PATH.test(path)) return 'test';
  if (EXAMPLE_PATH.test(path)) return 'example';
  if (DOCS_PATH.test(path)) return 'docs';
  return null;
}

/** Secretos con formato reconocible: aunque estén en pruebas o ejemplos, son claves reales filtradas. */
export const STRONG_SECRET = new Set(['secret-aws', 'secret-github', 'secret-stripe', 'secret-ai', 'secret-slack', 'secret-google', 'secret-private-key']);

// ───── Contexto léxico: ¿una coincidencia está en código, en un comentario o en una cadena? ─────
const C_LIKE = ['js', 'php', 'java', 'go', 'cs', 'c', 'ios', 'dart'];

/**
 * Recorre el archivo una vez y devuelve los tramos [inicio, fin, tipo] que no son código:
 * 'comment' (comentarios y docstrings de Python) y 'string' (contenido de cadenas, sin las comillas).
 * Es deliberadamente simple: las cadenas de una línea se cierran al final de la línea, así un
 * literal mal interpretado (p. ej. una expresión regular con comillas) solo afecta a esa línea.
 */
function lexRanges(text, groups) {
  const py = groups.includes('py');
  const cLike = C_LIKE.some((g) => groups.includes(g));
  const hash = py || groups.includes('rb') || groups.includes('sh') || groups.includes('php');
  if (!py && !cLike && !hash) return null;
  const multiQuote = groups.includes('js') || groups.includes('go') ? '`' : null;
  const interp = groups.includes('js'); // en JS, ${…} dentro de `…` es código
  const out = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    const c = text[i];
    if (cLike && c === '/' && text[i + 1] === '/') {
      const end = text.indexOf('\n', i); const e = end < 0 ? n : end;
      out.push([i, e, 'comment']); i = e; continue;
    }
    if (cLike && c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2); const e = end < 0 ? n : end + 2;
      out.push([i, e, 'comment']); i = e; continue;
    }
    if (hash && c === '#' && (i === 0 || /\s/.test(text[i - 1]))) {
      const end = text.indexOf('\n', i); const e = end < 0 ? n : end;
      out.push([i, e, 'comment']); i = e; continue;
    }
    if (py && (text.startsWith('"""', i) || text.startsWith("'''", i))) {
      const q = text.slice(i, i + 3);
      const end = text.indexOf(q, i + 3); const e = end < 0 ? n : end;
      const lineStart = text.lastIndexOf('\n', i - 1) + 1;
      const docstring = /^\s*$/.test(text.slice(lineStart, i)); // nada delante en la línea: docstring
      out.push([docstring ? i : i + 3, e, docstring ? 'comment' : 'string']);
      i = end < 0 ? n : end + 3; continue;
    }
    if (c === '`' && interp) {
      let j = i + 1, start = i + 1;
      while (j < n && text[j] !== '`') {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '$' && text[j + 1] === '{') {
          out.push([start, j, 'string']);
          let depth = 1; j += 2; // la expresión es código: se salta con llaves equilibradas
          while (j < n && depth) { if (text[j] === '{') depth++; else if (text[j] === '}') depth--; j++; }
          start = j; continue;
        }
        j++;
      }
      out.push([start, Math.min(j, n), 'string']);
      i = j + 1; continue;
    }
    if (c === '"' || c === "'" || c === multiQuote) {
      let j = i + 1;
      while (j < n && text[j] !== c && (c === multiQuote || text[j] !== '\n')) j += text[j] === '\\' ? 2 : 1;
      out.push([i + 1, Math.min(j, n), 'string']);
      i = j + 1; continue;
    }
    i++;
  }
  return out;
}

/** Tipo del tramo que contiene la posición (búsqueda binaria), o 'code'. */
function contextAt(ranges, pos) {
  let lo = 0, hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [a, b, kind] = ranges[mid];
    if (pos < a) hi = mid - 1;
    else if (pos >= b) lo = mid + 1;
    else return kind;
  }
  return 'code';
}
const COMMENT = /^\s*(\/\/|#(?![!{])|\*|\/\*|<!--|--\s)/;

const EXT_GROUP = (() => {
  const m = {};
  for (const [g, exts] of Object.entries(LANGS)) for (const e of exts) (m[e] ||= []).push(g);
  return m;
})();

/** Grupos de lenguaje de un archivo (o null si no se analiza su contenido). */
export function groupsOf(path) {
  const base = path.split('/').pop();
  const lower = base.toLowerCase();
  if (/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(path)) return ['gha', 'conf', 'any'];
  if (/^dockerfile|\.dockerfile$|^containerfile/i.test(base)) return ['docker', 'any'];
  if (/^\.env(\.|$)/i.test(base)) return ['conf', 'any'];
  if (lower === '.htaccess' || lower === 'nginx.conf' || lower === 'makefile' || lower === 'procfile') return ['conf', 'any'];
  // Configuración de registros de paquetes: se descarga para ver si de verdad guarda credenciales
  if (lower === '.npmrc' || lower === '.yarnrc' || lower === '.yarnrc.yml' || lower === '.pypirc') return ['conf', 'any'];
  const ext = lower.includes('.') ? lower.split('.').pop() : '';
  return EXT_GROUP[ext] ? [...EXT_GROUP[ext], 'any'] : null;
}

/** ¿Merece la pena descargar este archivo para analizarlo? */
export const MAX_CODE_SIZE = 400_000;

export function shouldFetch(f, isManifest) {
  if (isManifest(f.path)) return f.size < 8_000_000;
  if (SKIP_DIR.test(f.path) || SKIP_FILE.test(f.path)) return false;
  if (f.size > MAX_CODE_SIZE) return false;
  return groupsOf(f.path) !== null;
}

/** Código propio que no se analiza solo por su tamaño (no imágenes, librerías ni minificados). */
export function isLargeCode(f, isManifest) {
  return f.size > MAX_CODE_SIZE && !isManifest(f.path) && !SKIP_DIR.test(f.path) && !SKIP_FILE.test(f.path) && groupsOf(f.path) !== null;
}

function mask(text, secret) {
  if (!secret || secret.length < 8) return text;
  const shown = secret.slice(0, 4) + '•'.repeat(Math.min(12, secret.length - 6)) + secret.slice(-2);
  return text.split(secret).join(shown);
}

function snippetOf(lines, line, secret) {
  const out = [];
  for (let n = Math.max(1, line - 2); n <= Math.min(lines.length, line + 2); n++) {
    let t = lines[n - 1] ?? '';
    if (secret) t = mask(t, secret);
    if (t.length > 220) t = t.slice(0, 220) + '…';
    out.push({ n, text: t, hit: n === line });
  }
  return out;
}

const withGlobal = (re) => new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
const COMPILED = RULES.map((r) => ({ ...r, gre: withGlobal(r.re) }));

/** Analiza el contenido de un archivo y devuelve hallazgos. */
export function scanFile(engine, path, text) {
  const groups = groupsOf(path);
  if (!groups) return [];
  const findings = [];
  const isTest = TEST_PATH.test(path);
  const isI18n = I18N_PATH.test(path);
  const lineIdx = engine.lineIndex(text);
  const lines = text.split('\n');
  const minified = lines.length < 5 && text.length > 3000;
  const seen = new Set();
  const flaggedSecretLines = new Set();
  let ranges; // contexto léxico, solo si alguna regla lo necesita

  for (const rule of COMPILED) {
    if (!rule.langs.some((g) => groups.includes(g))) continue;
    const isSecret = rule.id.startsWith('secret-');
    if (minified && !isSecret) continue;
    if (isI18n && rule.id === 'secret-hardcoded') continue;
    if (rule.unlessFile && rule.unlessFile.test(text)) continue;
    const max = rule.maxPerFile ?? 5;
    let count = 0, extra = 0;
    rule.gre.lastIndex = 0;
    let m;
    while ((m = rule.gre.exec(text)) !== null) {
      if (m[0].length === 0) { rule.gre.lastIndex++; continue; }
      if (rule.exclude && rule.exclude.test(m[0])) continue;
      const line = lineOf(lineIdx, m.index);
      const lineText = lines[line - 1] || '';
      if (!isSecret && COMMENT.test(lineText)) continue;
      if (!isSecret) {
        // Comentarios y docstrings no son código; el contenido de una cadena tampoco, salvo para
        // las reglas que buscan precisamente dentro de cadenas (URLs, SQL, plantillas…)
        if (ranges === undefined) ranges = lexRanges(text, groups);
        const ctx = ranges ? contextAt(ranges, m.index) : 'code';
        if (ctx === 'comment' || (ctx === 'string' && !rule.inString)) continue;
      }
      if (rule.lineMust && !rule.lineMust.test(lineText)) continue;
      if (rule.lineNot && rule.lineNot.test(lineText)) continue;
      const key = `${rule.id}:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (count >= max) { extra++; continue; }
      count++;

      let sev = rule.sev;
      if (rule.escalate && rule.escalate.re.test(lineText)) sev = rule.escalate.sev;
      const secret = isSecret ? (m[0].match(/["'`]([^"'`]{6,})["'`]\s*$/)?.[1] || m[0]) : null;
      if (isSecret) flaggedSecretLines.add(line);

      findings.push({
        rule: rule.id, cat: rule.cat, api: rule.api, mobile: rule.mobile, sev, conf: rule.conf,
        ...textOf(rule),
        file: path, line, test: isTest,
        snippet: snippetOf(lines, line, secret),
      });
    }
    if (extra && findings.length) {
      const last = findings.filter((f) => f.rule === rule.id).pop();
      if (last) last.extra = extra;
    }
  }

  // Secretos genéricos por entropía (motor WASM)
  const isEnvFile = /(^|\/)\.env(\.|$)/i.test(path) || /\.(properties|tfvars|ini)$/i.test(path);
  if (!minified && !isI18n && (isEnvFile || groups.some((g) => g !== 'any' && g !== 'html'))) {
    let n = 0;
    for (let tok of engine.highEntropyTokens(text, 20, 4.2)) {
      if (n >= 3) break;
      // "CLAVE=valor" llega como un único token ('=' es válido en base64): separar
      const eq = tok.value.match(/^[A-Za-z_][\w.-]*=(?=[^=])/);
      if (eq) {
        const value = tok.value.slice(eq[0].length);
        if (value.length < 20) continue;
        tok = { start: tok.start + eq[0].length, value, entropy: engine.entropy(value) };
        if (tok.entropy < 4.2) continue;
      }
      const line = lineOf(lineIdx, tok.start);
      if (flaggedSecretLines.has(line)) continue;
      const lineText = lines[line - 1] || '';
      const v = tok.value;
      if ((v.match(/\//g) || []).length > 1 || (v.match(/\./g) || []).length > 1) continue; // rutas, dominios
      if (/^(sha\d+|md5)-|^[0-9a-f]{32,64}$/i.test(v) || /integrity|data:|https?:\/\//i.test(lineText)) continue;
      if (/^[A-Z0-9_]+$/.test(v) || /^[a-z_]+$/i.test(v)) continue; // constantes / identificadores
      // Referencias a otro sitio, no el valor: settings.X, secrets.X, ${{ secrets.X }}, process.env.X…
      if (/^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+$/.test(v) || /\$\{\{|process\.env|os\.environ|getenv\(/i.test(lineText)) continue;
      const before = lineText.slice(0, Math.max(0, tok.start - (lineIdx[line - 2] ?? -1) - 1));
      const keyish = /(key|secret|token|passw|pwd|auth|credential|bearer|private|signature|salt)[\w"'\]]*\s*[:=]|bearer\s*$/i.test(before);
      if (!(keyish || (isEnvFile && /=\s*["']?$/.test(before)))) continue;
      if (isTest && /fake|dummy|test|mock|example/i.test(lineText)) continue;
      n++;
      flaggedSecretLines.add(line);
      findings.push({
        rule: 'secret-entropy', cat: 'A07', sev: 'medium', conf: 'low',
        title: t('Posible secreto expuesto: valor aleatorio con nombre de clave', 'Possible exposed secret: random value with a key-like name'),
        what: t(`Hemos encontrado un valor de ${v.length} caracteres que parece aleatorio, asignado a una variable con nombre de clave o de contraseña. Todo indica que es un secreto: si es real, cualquiera con acceso al código podría utilizarlo.`,
          `We found a ${v.length}-character value that looks random, assigned to a variable named like a key or password. Everything suggests it is a secret: if it is real, anyone with access to the code could use it.`),
        fix: t(['Comprobar si es una credencial real. Si lo es, revocarla y generar una nueva.', 'Hacer que la aplicación la lea de una variable de entorno o de un gestor de secretos, en lugar de tenerla escrita.', 'Si es un valor público o de pruebas, este aviso se puede ignorar.'],
          ['Check whether it is a real credential. If it is, revoke it and generate a new one.', 'Make the application read it from an environment variable or a secrets manager instead of having it written down.', 'If it is a public or test value, this warning can be ignored.']),
        file: path, line, test: isTest, entropy: tok.entropy,
        snippet: snippetOf(lines, line, v),
      });
    }
  }
  return findings;
}

// Configuración de registros que solo es un problema si guarda credenciales
const REGISTRY_RC = /(^|\/)\.(npmrc|yarnrc(\.yml)?|pypirc)$/i;
const REGISTRY_CREDS = /_auth(Token)?\s*[=:]|_password\s*[=:]|npmAuthToken|npmAuthIdent|^\s*password\s*[=:]/im;

// .env subido al repositorio: ¿guarda algún secreto real o solo valores de ejemplo?
const ENV_SECRET_KEY = /KEY|SECRET|TOKEN|PASSW|PWD|CREDENTIAL|AUTH|DSN/i;
const ENV_PLACEHOLDER = /^(|changethis|change[_-]?me|example\S*|your[\w-]*|x{3,}|placeholder|secret|password|dummy|test|none|null|<[^>]*>|\$\{[^}]*\})$/i;
export function envHasRealSecrets(text) {
  for (const line of text.split('\n')) {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*(.*)$/);
    if (!m || !ENV_SECRET_KEY.test(m[1])) continue;
    const v = m[2].replace(/\s+#.*$/, '').trim().replace(/^(["'])(.*)\1$/, '$2');
    if (!ENV_PLACEHOLDER.test(v)) return true;
  }
  return false;
}

/** Reglas que dependen solo del nombre del archivo (y, para .npmrc y similares, de si guardan credenciales). */
export function scanPaths(paths, texts = new Map()) {
  const out = [];
  for (const p of paths) {
    if (SKIP_DIR.test(p)) continue;
    for (const r of FILE_RULES) {
      if (r.id === 'file-credentials' && REGISTRY_RC.test(p) && texts.has(p) && !REGISTRY_CREDS.test(texts.get(p))) continue;
      if (r.test(p)) {
        const f = { rule: r.id, cat: r.cat, api: r.api, mobile: r.mobile, sev: r.sev, conf: r.conf, ...textOf(r), file: p, line: null, test: TEST_PATH.test(p) };
        if (r.id === 'file-env' && texts.has(p) && !envHasRealSecrets(texts.get(p))) {
          Object.assign(f, { sev: 'low', title: t('Archivo .env de ejemplo en el repositorio', 'Sample .env file in the repository'),
            what: t('Hay un archivo .env subido al repositorio, aunque sus contraseñas y claves parecen valores de ejemplo (como «changethis») o están vacías. No es una fuga, pero es fácil acabar desplegando con esos valores, o rellenarlo un día con los reales y subirlo sin advertirlo.',
              'There is a .env file committed to the repository, although its passwords and keys look like sample values (such as “changethis” or empty). It is not a leak, but it is easy to end up deploying with those values, or to fill it in one day with the real ones and commit it without noticing.'),
            fix: t(['Renombrarlo a .env.example y añadir .env al archivo .gitignore.', 'Comprobar que en producción esos valores se sustituyen por otros propios y seguros.'],
              ['Rename it to .env.example and add .env to the .gitignore file.', 'Make sure those values are replaced with the project’s own secure ones in production.']) });
        }
        out.push(f);
      }
    }
  }
  return out;
}

/** Comprobaciones a nivel de proyecto (lo que falta, más que lo que sobra). */
export function scanRepo(paths, texts) {
  const out = [];
  const set = new Set(paths);
  const has = (re) => paths.some((p) => re.test(p));
  const add = (o) => out.push({ conf: 'medium', line: null, test: false, ...o });
  // Solo el código del proyecto: un ejemplo con Express no convierte una librería en un servidor
  const allCode = [...texts.entries()].filter(([p]) => !SKIP_DIR.test(p) && !pathKind(p));
  // Fuera de comentarios: un «require('express')» en un comentario JSDoc no es usar Express
  const lexCache = new Map();
  const anyText = (re) => allCode.some(([p, t]) => {
    if (!re.test(t)) return false;
    if (!lexCache.has(p)) lexCache.set(p, lexRanges(t, groupsOf(p) || []));
    const ranges = lexCache.get(p);
    if (!ranges) return true;
    for (const m of t.matchAll(withGlobal(re))) if (contextAt(ranges, m.index) !== 'comment') return true;
    return false;
  });

  if (!has(/(^|\/)SECURITY(\.md|\.txt|\.rst)?$/i)) {
    add({ rule: 'repo-no-security-md', cat: 'A06', sev: 'info', conf: 'high', file: null,
      title: t('Sin política de divulgación de vulnerabilidades (SECURITY.md)', 'No vulnerability disclosure policy (SECURITY.md)'),
      what: t('El repositorio no tiene un archivo SECURITY.md ni otra política de este tipo.', 'The repository has no SECURITY.md file or any other policy of this kind.'),
      fix: t(['Crear un archivo SECURITY.md con un correo de contacto y el plazo de respuesta comprometido.', 'En GitHub, activar además el aviso privado de vulnerabilidades, en el apartado de seguridad de la configuración del repositorio.'],
        ['Create a SECURITY.md file with a contact email and the committed response time.', 'On GitHub, also turn on private vulnerability reporting, in the security section of the repository settings.']) });
  }

  const manifests = paths.filter((p) => !SKIP_DIR.test(p) && /(^|\/)(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|composer\.json|go\.mod|Gemfile|Cargo\.toml|pom\.xml|build\.gradle(\.kts)?|[^/]+\.csproj|pubspec\.yaml|Package\.swift)$/.test(p));
  if (manifests.length && !has(/(^|\/)(\.github\/dependabot\.ya?ml|renovate\.json5?|\.renovaterc(\.json)?|\.github\/renovate\.json5?)$/)) {
    add({ rule: 'repo-no-dep-updates', cat: 'A03', sev: 'low', conf: 'high', file: null,
      title: t('Sin actualizaciones automáticas de dependencias (Dependabot / Renovate)', 'No automatic dependency updates (Dependabot / Renovate)'),
      what: t('No se ha encontrado Dependabot ni Renovate, que avisan cuando una librería publica una versión nueva o un fallo de seguridad.', 'Neither Dependabot nor Renovate was found; they warn when a library publishes a new version or a security flaw.'),
      fix: t(['Añadir un archivo de configuración de Dependabot; GitHub ayuda a crearlo desde la configuración de seguridad del repositorio.', 'Activar también las actualizaciones de seguridad automáticas de Dependabot.'],
        ['Add a Dependabot configuration file; GitHub helps create it from the repository’s security settings.', 'Also turn on Dependabot’s automatic security updates.']) });
  }

  for (const pkg of paths.filter((p) => /(^|\/)package\.json$/.test(p) && !SKIP_DIR.test(p))) {
    const dir = pkg.slice(0, -'package.json'.length);
    const text = texts.get(pkg);
    let j = null;
    try { j = JSON.parse(text || ''); } catch { /* ignorar */ }
    const hasDeps = j && (Object.keys(j.dependencies || {}).length + Object.keys(j.devDependencies || {}).length) > 0;
    const isWorkspaceChild = dir && set.has('package.json') && ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'].some((l) => set.has(l));
    // Una librería publicada no sube archivo de bloqueo (quien la instala no lo usa): no es un fallo
    const isLibrary = j && !j.private && !j.scripts?.start && (j.main || j.exports || j.files);
    if (hasDeps && !isWorkspaceChild && !isLibrary && !['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock', 'npm-shrinkwrap.json'].some((l) => set.has(dir + l))) {
      add({ rule: 'repo-no-lockfile', cat: 'A03', sev: 'medium', file: pkg,
        title: t('Cadena de suministro: dependencias sin bloquear (sin package-lock.json)', 'Supply chain: unlocked dependencies (no package-lock.json)'),
        what: t('El proyecto de Node.js no tiene archivo de bloqueo de versiones (como package-lock.json). Cada instalación puede descargar versiones distintas de las librerías, también de las que se instalan de forma indirecta.', 'The Node.js project has no lockfile (such as package-lock.json). Each install may download different versions of the libraries, including those installed indirectly.'),
        fix: t(['Instalar las dependencias una vez en local y subir al repositorio el package-lock.json que se genera.', 'En la integración continua y en producción, instalar con npm ci, que usa exactamente esas versiones.'],
          ['Install the dependencies once locally and commit the package-lock.json that is generated.', 'In continuous integration and in production, install with npm ci, which uses exactly those versions.']) });
    }
    if (j) {
      const risky = [];
      for (const deps of [j.dependencies, j.devDependencies, j.optionalDependencies]) {
        for (const [n, v] of Object.entries(deps || {})) {
          if (/^(\*|latest|x|)$/i.test(String(v).trim())) risky.push(`${n}: "${v}"`);
          else if (/^(git|git\+\w+|https?):\/\/|^github:|^[\w-]+\/[\w.-]+(#.*)?$/.test(String(v))) risky.push(`${n}: "${v}"`);
        }
      }
      if (risky.length) {
        add({ rule: 'deps-wildcard', cat: 'A03', sev: 'medium', file: pkg,
          title: t('Cadena de suministro: dependencias sin versión fija o de origen no verificado', 'Supply chain: dependencies without a fixed version or from unverified sources'),
          what: t('Algunas librerías aceptan cualquier versión o se descargan directamente de un repositorio de Git o de una dirección web: ', 'Some libraries accept any version or are downloaded straight from a Git repository or a web address: ')
            + `${risky.slice(0, 6).map((r) => r.split(':')[0]).join(', ')}${risky.length > 6 ? '…' : ''}. `
            + t('Si su autor, o alguien que se haga con su cuenta, publica una versión maliciosa, el proyecto la instalará sin que nadie lo revise.', 'If their author, or someone who takes over their account, publishes a malicious version, the project will install it without anyone reviewing it.'),
          fix: t(['Indicar para cada librería una versión concreta, o un rango limitado a versiones compatibles.', 'Usar paquetes publicados en el registro oficial en lugar de descargarlos de repositorios de Git o de direcciones web.'],
            ['Give each library a specific version, or a range limited to compatible versions.', 'Use packages published in the official registry instead of downloading them from Git repositories or web addresses.']) });
      }
    }
  }

  for (const req of paths.filter((p) => /(^|\/)requirements[\w.-]*\.txt$/.test(p))) {
    const lines = (texts.get(req) || '').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && !l.startsWith('-'));
    const loose = lines.filter((l) => !/==/.test(l));
    if (loose.length) {
      add({ rule: 'deps-unpinned-py', cat: 'A03', sev: 'low', file: req,
        title: t('Cadena de suministro: dependencias de Python sin versión fija', 'Supply chain: Python dependencies without a fixed version'),
        what: t(`Hay ${loose.length} dependencia(s) de Python sin una versión exacta, por ejemplo `, `There are ${loose.length} Python dependenc${loose.length === 1 ? 'y' : 'ies'} without an exact version, for example `)
          + `${loose.slice(0, 3).map((l) => l.split(/[<>=!~;\[\s]/)[0]).join(', ')}. `
          + t('Así no se pueden comparar con la base de datos de vulnerabilidades, y cada instalación puede traer versiones distintas.', 'That way they cannot be compared with the vulnerability database, and each install may bring different versions.'),
        fix: t(['Fijar la versión exacta de cada dependencia; las versiones instaladas se obtienen con pip freeze.', 'O usar una herramienta con archivo de bloqueo, como pip-tools o Poetry.'],
          ['Pin the exact version of each dependency; the installed versions can be listed with pip freeze.', 'Or use a tool with a lockfile, such as pip-tools or Poetry.']) });
    }
  }

  for (const df of paths.filter((p) => /(^|\/)(Dockerfile[\w.-]*|[\w.-]+\.dockerfile|Containerfile)$/i.test(p) && !SKIP_DIR.test(p))) {
    const src = texts.get(df);
    if (src && /^\s*FROM\s/im.test(src) && !/^\s*USER\s+(?!root\b|0\b)\S+/im.test(src) && !/distroless|nonroot/i.test(src)) {
      add({ rule: 'docker-root', cat: 'A02', sev: 'medium', file: df,
        title: t('Contenedor ejecutado como root', 'Container running as root'),
        what: t('El Dockerfile no indica un usuario sin privilegios (USER), así que la aplicación se ejecuta como administrador (root) dentro del contenedor.', 'The Dockerfile does not set an unprivileged user (USER), so the application runs as administrator (root) inside the container.'),
        fix: t(['Crear un usuario sin privilegios en el Dockerfile y cambiar a él antes de arrancar la aplicación.', 'Muchas imágenes oficiales ya traen uno preparado; por ejemplo, las de Node.js tienen el usuario node.'],
          ['Create an unprivileged user in the Dockerfile and switch to it before starting the application.', 'Many official images already include one; for example, the Node.js ones have the node user.']) });
    }
  }

  const usesExpress = anyText(/require\(\s*["']express["']\s*\)|from\s+["']express["']/);
  if (usesExpress && !anyText(/["']helmet["']/)) {
    add({ rule: 'repo-no-helmet', cat: 'A02', sev: 'low', conf: 'low', file: null,
      title: t('Faltan las cabeceras de seguridad HTTP (helmet)', 'Missing HTTP security headers (helmet)'),
      what: t('La aplicación utiliza Express, pero no parece configurar estas cabeceras (por ejemplo, con helmet), que indican qué scripts ejecutar o si la página se puede incrustar en otra web.', 'The application uses Express, but it does not seem to set these headers (for example, with helmet), which say which scripts to run or whether the page can be embedded in another website.'),
      fix: t(['Instalar la librería helmet y activarla al arrancar la aplicación.'], ['Install the helmet library and turn it on when the application starts.']) });
  }

  const hasLogin = anyText(/\.(post|route|all)\s*\(\s*["'`][^"'`]*\/(login|signin|sign-in|log-in|auth\/login|token|session)s?["'`]|@(app|bp|router|blueprint)\.(route|post)\s*\(\s*["'][^"']*\/(login|signin|token)|path\(\s*["'](api\/)?(login|signin|token)/i);
  if (hasLogin && !anyText(/rate[-_]?limit|ratelimit|express-brute|rate-limiter-flexible|slowapi|flask_limiter|flask-limiter|django_ratelimit|django-axes|\baxes\b|throttl|rack[-_]attack|bucket4j|RateLimiter|limiter/i)) {
    add({ rule: 'repo-no-rate-limit', cat: 'A06', sev: 'medium', conf: 'low', file: null,
      title: t('Fuerza bruta: inicio de sesión sin límite de intentos', 'Brute force: login without an attempt limit'),
      what: t('Hay una ruta de inicio de sesión, pero no se ha encontrado nada que limite el número de intentos.', 'There is a login route, but nothing was found that limits the number of attempts.'),
      fix: t(['Limitar los intentos por dirección IP y por usuario, con librerías como express-rate-limit, Flask-Limiter o django-axes.', 'Bloquear la cuenta durante un tiempo tras varios fallos y ofrecer la verificación en dos pasos.'],
        ['Limit attempts per IP address and per user, with libraries such as express-rate-limit, Flask-Limiter or django-axes.', 'Lock the account for a while after several failures and offer two-step verification.']) });
  }

  const usesGraphql = anyText(/apollo-server|@apollo\/server|graphql-yoga|express-graphql|graphql-http|mercurius|graphene|strawberry|ariadne|graphql-java|gqlgen/);
  if (usesGraphql && !anyText(/depthLimit|depth-limit|depth_limit|max_depth|maxDepth|query-complexity|queryComplexity|cost-analysis|costAnalysis|QueryDepthLimiter|MaxQueryDepth|complexityLimit/i)) {
    add({ rule: 'api-graphql-no-limits', cat: 'A06', api: 'API4', mobile: 'OTRO', sev: 'medium', conf: 'low', file: null,
      title: t('Consumo de recursos sin límite: GraphQL sin límite de profundidad ni coste', 'Unrestricted resource consumption: GraphQL without depth or cost limits'),
      what: t('El proyecto utiliza GraphQL, pero no se ha encontrado ningún límite de profundidad ni de complejidad de las consultas.', 'The project uses GraphQL, but no limit on query depth or complexity was found.'),
      fix: t(['Añadir un límite de profundidad, por ejemplo con graphql-depth-limit, o con la opción equivalente del servidor de GraphQL.', 'Limitar también el coste de cada consulta y el tamaño de las listas que devuelve.'],
        ['Add a depth limit, for example with graphql-depth-limit, or with the equivalent option of the GraphQL server.', 'Also limit the cost of each query and the size of the lists it returns.']) });
  }

  if (!set.has('.gitignore') && paths.length > 5) {
    add({ rule: 'repo-no-gitignore', cat: 'A02', sev: 'low', conf: 'high', file: null,
      title: t('Falta el archivo .gitignore', 'Missing .gitignore file'),
      what: t('El repositorio no tiene archivo .gitignore. Sin él, es fácil subir por error archivos con contraseñas, dependencias o datos locales.', 'The repository has no .gitignore file. Without it, it is easy to commit files with passwords, dependencies or local data by mistake.'),
      fix: t(['Crear un .gitignore (en github.com/github/gitignore hay plantillas para cada lenguaje) e incluir al menos los archivos .env, las claves privadas y la carpeta de dependencias.'],
        ['Create a .gitignore (github.com/github/gitignore has templates for every language) and include at least .env files, private keys and the dependencies folder.']) });
  }
  return out;
}

/** Cómo actualizar una librería con la herramienta de su ecosistema. */
function updateHint(dep, target) {
  const to = target ? t(` a la versión ${target}`, ` to version ${target}`) : '';
  switch (dep.ecosystem) {
    case 'npm': return t(`Probar la corrección automática con npm audit fix, o actualizarla${to} con npm install.`, `Try the automatic fix with npm audit fix, or update it${to} with npm install.`);
    case 'PyPI': return t(`Actualizarla${to} con pip install y actualizar también el requirements.txt o el archivo de bloqueo.`, `Update it${to} with pip install and also update the requirements.txt or the lockfile.`);
    case 'Maven': return t(`Cambiar la versión${to} en pom.xml, en build.gradle o en gradle/libs.versions.toml. Si es una librería indirecta, se puede forzar la versión en la sección dependencyManagement de Maven o con las restricciones de versión (constraints) de Gradle.`,
      `Change the version${to} in pom.xml, build.gradle or gradle/libs.versions.toml. If it is an indirect library, the version can be forced in Maven’s dependencyManagement section or with Gradle’s version constraints.`);
    case 'NuGet': return t(`Actualizarla${to} desde el gestor de paquetes NuGet del editor o con el comando dotnet add package.`, `Update it${to} from the editor’s NuGet package manager or with the dotnet add package command.`);
    case 'Pub': return t('Cambiar la versión en pubspec.yaml y ejecutar flutter pub upgrade (o dart pub upgrade).', 'Change the version in pubspec.yaml and run flutter pub upgrade (or dart pub upgrade).');
    case 'SwiftURL': return t('Subir la versión mínima del paquete en Package.swift, o en Xcode desde Package Dependencies, y actualizar los paquetes.', 'Raise the package’s minimum version in Package.swift, or in Xcode under Package Dependencies, and update the packages.');
    default: return t('Actualizar la versión en el manifiesto y volver a generar el archivo de bloqueo.', 'Update the version in the manifest and regenerate the lockfile.');
  }
}

/** ¿Admite el rango de npm (^ o ~ sobre dep.version) la versión indicada? */
export function rangeAllows(dep, version) {
  if (!dep.range || !version) return false;
  const num = (v) => v.split(/[.+-]/).slice(0, 3).map((x) => Number(x) || 0);
  const [a, b, c] = num(dep.version), [x, y, z] = num(version);
  const notLower = x > a || (x === a && (y > b || (y === b && z >= c)));
  if (!notLower) return false;
  if (dep.range === '~') return x === a && y === b;
  return a > 0 ? x === a : b > 0 ? x === 0 && y === b : x === 0 && y === 0 && z === c; // semántica de ^ en npm
}

/** Hallazgos de dependencias vulnerables (OSV) con explicación sencilla. */
export function depFindings(results) {
  return results.map(({ dep, vulns }) => {
    const sev = vulns.map((v) => v.severity).sort((a, b) => SEVERITY[a].order - SEVERITY[b].order)[0];
    const fixes = vulns.map((v) => v.fixed).filter(Boolean);
    const target = fixes.sort((a, b) => {
      const pa = a.split(/[.-]/).map(Number), pb = b.split(/[.-]/).map(Number);
      for (let i = 0; i < 4; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pb[i] || 0) - (pa[i] || 0);
      return 0;
    })[0];
    // Todas tienen arreglo dentro del rango (^ / ~): una instalación nueva ya trae una versión arreglada
    if (dep.range && vulns.every((v) => rangeAllows(dep, v.fixed))) {
      const spec = `${dep.range}${dep.version}`;
      return {
        rule: 'dep-vulnerable', cat: 'A03', sev: 'low', conf: 'high',
        title: t(`${dep.name} ${spec} todavía admite versiones con vulnerabilidades conocidas`, `${dep.name} ${spec} still allows versions with known vulnerabilities`),
        what: t(`El proyecto pide ${dep.name} con el rango ${spec}. Una instalación nueva descarga ya una versión arreglada, pero el rango sigue permitiendo la ${dep.version}, que tiene fallos de seguridad publicados, y es la que podría quedarse en un equipo o en una caché antigua.`,
          `The project asks for ${dep.name} with the range ${spec}. A fresh install already downloads a fixed version, but the range still allows ${dep.version}, which has published security flaws, and that is the one that could linger on a machine or in an old cache.`),
        fix: [
          t(`Subir la versión mínima del rango a ${dep.range}${target} para impedir que se instale una vulnerable.`, `Raise the range’s minimum version to ${dep.range}${target} so a vulnerable one cannot be installed.`),
          t('Si hay archivo de bloqueo (package-lock.json), actualizarlo con npm update y subirlo al repositorio.', 'If there is a lockfile (package-lock.json), update it with npm update and commit it.'),
        ],
        file: dep.source, line: null, test: false,
        advisories: vulns,
        package: dep,
      };
    }
    const n = vulns.length;
    return {
      rule: 'dep-vulnerable', cat: 'A03', sev, conf: 'high',
      title: t(`${dep.name} ${dep.version} tiene ${n} vulnerabilidad${n > 1 ? 'es' : ''} conocida${n > 1 ? 's' : ''}`, `${dep.name} ${dep.version} has ${n} known vulnerabilit${n > 1 ? 'ies' : 'y'}`),
      what: t(`El proyecto utiliza ${dep.name} (${ecosystemLabel(dep.ecosystem)}) en la versión ${dep.version}, afectada por fallos publicados. Cualquiera puede consultar en qué consisten y cómo aprovecharlos.`,
        `The project uses ${dep.name} (${ecosystemLabel(dep.ecosystem)}) at version ${dep.version}, which is affected by published flaws. Anyone can look up what they are and how to exploit them.`),
      fix: [
        target ? t(`Actualizar ${dep.name} a la versión ${target} o superior.`, `Update ${dep.name} to version ${target} or later.`) : t(`Buscar una versión más reciente de ${dep.name} sin vulnerabilidades o una alternativa mantenida.`, `Look for a newer version of ${dep.name} without vulnerabilities, or a maintained alternative.`),
        updateHint(dep, target),
        t('Después de actualizar, ejecutar las pruebas por si la nueva versión trae cambios incompatibles.', 'After updating, run the tests in case the new version brings breaking changes.'),
      ],
      file: dep.source, line: null, test: false,
      advisories: vulns,
      package: dep,
    };
  });
}

// ───── Tipo de proyecto: qué reglas aplican a cada uno ─────
export const PROJECT_TYPES = ['web', 'api', 'mobile'];

/**
 * Tipos de proyecto a los que aplica una regla. Las específicas de una plataforma
 * solo se informan si el usuario ha marcado ese tipo; el resto (secretos, inyección,
 * criptografía, configuración, librerías, Docker, CI…) aplica a todos.
 */
export function scopeOf(ruleId) {
  if (/^mob-/.test(ruleId)) return ['mobile'];
  if (/^api-/.test(ruleId)) return ['api'];
  if (/^(xss-|web-)|^int-sri$|^ac-csrf-disabled$/.test(ruleId)) return ['web'];
  return PROJECT_TYPES;
}

/** Deja solo los hallazgos que aplican a alguno de los tipos indicados. */
export function filterByTypes(findings, types) {
  return findings.filter((f) => scopeOf(f.rule).some((t) => types.includes(t)));
}

/** Normaliza lo que llega del formulario o de la URL (?tipo=web,api / todo / movil). */
export function parseTypes(value) {
  const raw = (Array.isArray(value) ? value : String(value || '').split(/[\s,+]+/)).map((t) => String(t).toLowerCase().trim());
  if (raw.includes('todo') || raw.includes('all')) return [...PROJECT_TYPES];
  const alias = { movil: 'mobile', 'móvil': 'mobile', mobile: 'mobile', web: 'web', api: 'api' };
  const out = PROJECT_TYPES.filter((t) => raw.some((r) => alias[r] === t));
  return out.length ? out : null;
}

/** Resumen: recuentos, puntuación 0-100, nota y veredicto. */
export function summarize(findings) {
  const bySev = Object.fromEntries(SEV_KEYS.map((k) => [k, 0]));
  const byStd = Object.fromEntries(STD_KEYS.map((k) => [k, {}]));
  for (const f of findings) {
    bySev[f.sev]++;
    f.std ||= classify(f);
    for (const std of STD_KEYS) {
      const c = f.std[std];
      byStd[std][c] ||= Object.fromEntries(SEV_KEYS.map((k) => [k, 0]));
      byStd[std][c][f.sev]++;
    }
  }
  const groups = new Map();
  for (const f of findings) {
    const w = SEVERITY[f.sev].weight * (f.conf === 'low' ? 0.5 : 1);
    const k = `${f.rule}|${f.sev}`;
    const g = groups.get(k) || { w, n: 0 };
    g.n++;
    groups.set(k, g);
  }
  let penalty = 0;
  for (const { w, n } of groups.values()) penalty += w * (1 + Math.log2(n));
  let score = Math.round(100 * Math.exp(-penalty / 50));
  if (bySev.critical) score = Math.min(score, 49);
  else if (bySev.high) score = Math.min(score, 74);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  const verdict = bySev.critical ? 'fail' : bySev.high ? 'warn' : 'pass';
  return { bySev, byCat: byStd.web, byStd, score, grade, verdict, total: findings.length };
}

// Manifiestos de dependencias: con ellos y la lista de rutas basta para adivinar el tipo
const DETECT_MANIFEST = /(^|\/)(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile|go\.mod|pom\.xml|build\.gradle(\.kts)?|Gemfile|composer\.json)$/i;
// Carpetas cuyo HTML no indica que el proyecto sea una web (documentación, ejemplos, pruebas)
const NOT_APP_DIR = /(^|\/)(docs?|examples?|samples?|tests?|__tests__|spec)\//i;

/** Manifiestos cercanos a la raíz que conviene leer para detectProfile antes de analizar. */
export function detectionFiles(paths) {
  return paths.filter((p) => DETECT_MANIFEST.test(p) && !SKIP_DIR.test(p) && !NOT_APP_DIR.test(p) && p.split('/').length <= 3)
    .sort((a, b) => a.split('/').length - b.split('/').length).slice(0, 10);
}

/**
 * Tipos de proyecto (web, api, mobile) que se deducen de los archivos. Funciona con las
 * rutas y los manifiestos (detectionFiles); con el código descargado afina más.
 * std: el principal, con el que se abre el informe.
 */
export function detectProfile(paths, texts = new Map()) {
  const has = (re) => paths.some((p) => !SKIP_DIR.test(p) && re.test(p));
  const own = [...texts].filter(([p]) => !SKIP_DIR.test(p));
  const manifests = own.filter(([p]) => DETECT_MANIFEST.test(p)).map(([, t]) => t).join('\n');
  const anyText = (re) => own.some(([, t]) => re.test(t));

  const mobile = has(/(^|\/)AndroidManifest\.xml$/) || has(/(^|\/)Info\.plist$/) || has(/\.xcodeproj\//) || has(/(^|\/)pubspec\.yaml$/) ||
    /"(react-native|expo|@capacitor\/core|cordova-android|@ionic\/[\w-]+)"\s*:/.test(manifests);
  const api = has(/(^|\/)(openapi|swagger)[\w.-]*\.(ya?ml|json)$/i) || has(/\.(graphql|gql)$/i) ||
    // Frameworks de servidor y de APIs en el código…
    anyText(/from\s+fastapi\s+import|\brest_framework\b|@RestController|\bgin\.Default\(\)|\becho\.New\(\)|apollo-server|@apollo\/server|graphql-yoga|@nestjs\/core|\bActionController::API\b/) ||
    anyText(/require\(\s*["'](express|fastify|koa|hapi)["']\s*\)|from\s+["'](express|fastify|koa|hono)["']|from\s+flask\s+import|@(app|router)\.(get|post|route)\(|http\.HandleFunc|http\.ListenAndServe/) ||
    // …o en las dependencias
    /"(express|fastify|koa|@hapi\/hapi|hono|@nestjs\/core|apollo-server[\w-]*|@apollo\/server|graphql-yoga|slim\/slim|laravel\/lumen-framework)"\s*:/.test(manifests) ||
    /(^|["'\s])(fastapi|flask|djangorestframework)\s*([<>=~!;"',[]|$)/im.test(manifests) ||
    /github\.com\/(gin-gonic\/gin|labstack\/echo|gofiber\/fiber|go-chi\/chi|gorilla\/mux)\b|spring-boot-starter-web|gem\s+["'](sinatra|grape)["']/.test(manifests);
  // El código de una app React Native o Flutter también tiene .tsx/.html: no cuenta como web
  const web = !mobile && paths.some((p) => !SKIP_DIR.test(p) && !NOT_APP_DIR.test(p) &&
    (/\.(html?|jsx|tsx|vue|svelte|erb|ejs|hbs|twig|cshtml|razor|jinja2?|j2)$/i.test(p) || /(^|\/)(templates|views)\//.test(p)));

  const types = [web && 'web', api && 'api', mobile && 'mobile'].filter(Boolean);
  if (!types.length) types.push('web');
  return { std: mobile ? 'mobile' : web || !api ? 'web' : 'api', types };
}
