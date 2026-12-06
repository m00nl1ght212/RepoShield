// Hallazgos ignorados a propósito: comentarios en el código y archivo .reposhield.json.
//
// En el código (cualquier sintaxis de comentario):
//   eval(x) // reposhield-ignore inj-eval -- solo se usa con datos internos
//   # reposhield-ignore-next-line secret-hardcoded -- clave de pruebas
// Sin ids de regla se ignoran todas las reglas de esa línea.
//
// En .reposhield.json (raíz del repositorio):
//   { "ignore": [
//       { "rule": "inj-eval", "path": "scripts/**", "reason": "Herramientas internas" },
//       { "path": "docs/**" },
//       { "rule": "repo-no-security-md", "reason": "Lo gestiona la organización" },
//       { "package": "lodash", "reason": "Pendiente de migrar (#123)" } ] }

import { t } from './i18n.js';
export const CONFIG_FILE = '.reposhield.json';

const MARK = /reposhield-ignore(-next-line)?\b([^\n]*)/i;

/** Lee "regla-a, regla-b -- motivo" (todo opcional). */
// Los ids de regla siempre llevan guion (inj-eval, secret-aws…); el resto es el motivo.
const RULE_ID = /^[a-z]\w*-[\w-]+$/i;
function parseMark(rest) {
  const text = rest.replace(/\s*(\*\/|-->|%>|\?>)\s*$/, '').trim();
  const sep = text.search(/(^|\s)(--|—)(\s|$)/);
  const head = sep < 0 ? text : text.slice(0, sep);
  const tail = sep < 0 ? '' : text.slice(sep).replace(/^\s*(--|—)\s*/, '');
  const tokens = head.split(/[\s,]+/).filter(Boolean);
  const rules = tokens.filter((t) => RULE_ID.test(t));
  const extra = tokens.filter((t) => !RULE_ID.test(t)).join(' ');
  return { rules, reason: [extra, tail].filter(Boolean).join(' — ') };
}

function inlineMatch(lines, f) {
  if (!f.line || !lines) return null;
  const check = (n, nextLine) => {
    const m = (lines[n - 1] || '').match(MARK);
    if (!m || Boolean(m[1]) !== nextLine) return null;
    const { rules, reason } = parseMark(m[2]);
    return !rules.length || rules.includes(f.rule) ? { by: 'inline', reason, where: `${f.file}:${n}` } : null;
  };
  return check(f.line, false) || check(f.line - 1, true);
}

/** Glob sencillo: ** (cualquier ruta), * (dentro de una carpeta), ? (un carácter). */
export function globToRe(glob) {
  let re = '';
  const g = glob.replace(/^\.?\//, '');
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*' && g[i + 1] === '*') { re += g[i + 2] === '/' ? '(?:.*/)?' : '.*'; i += g[i + 2] === '/' ? 2 : 1; }
    else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  // "docs" o "docs/" equivalen a todo lo que hay dentro
  return new RegExp(`^${re}${/\/$/.test(g) ? '.*' : '(?:/.*)?'}$`);
}

/** Valida y normaliza .reposhield.json. Devuelve { rules, error }. */
export function parseConfig(text) {
  if (text == null) return { rules: [], error: null };
  let j;
  try { j = JSON.parse(text); } catch (e) { return { rules: [], error: t(`${CONFIG_FILE} no es JSON válido (${e.message}). No se ha aplicado.`, `${CONFIG_FILE} is not valid JSON (${e.message}). It was not applied.`) }; }
  const list = Array.isArray(j?.ignore) ? j.ignore : null;
  if (!list) return { rules: [], error: t(`${CONFIG_FILE} debe tener una lista "ignore". No se ha aplicado.`, `${CONFIG_FILE} must have an "ignore" list. It was not applied.`) };
  const rules = [];
  const bad = [];
  list.forEach((e, i) => {
    const ruleIds = e && (Array.isArray(e.rule) ? e.rule : e.rule ? [e.rule] : []);
    if (!e || typeof e !== 'object' || (!ruleIds.length && !e.path && !e.package) || ruleIds.some((r) => typeof r !== 'string') ||
        (e.path != null && typeof e.path !== 'string') || (e.package != null && typeof e.package !== 'string')) { bad.push(i + 1); return; }
    rules.push({ rules: ruleIds, path: e.path ? globToRe(e.path) : null, pathText: e.path || null, package: e.package || null, reason: String(e.reason || '') });
  });
  return { rules, error: bad.length ? t(`${CONFIG_FILE}: se han descartado las entradas ${bad.join(', ')} (cada una necesita "rule", "path" o "package").`, `${CONFIG_FILE}: entries ${bad.join(', ')} were discarded (each one needs "rule", "path" or "package").`) : null };
}

function configMatch(rules, f) {
  for (const r of rules) {
    if (r.rules.length && !r.rules.includes(f.rule)) continue;
    if (r.path && !(f.file && r.path.test(f.file))) continue;
    if (r.package && f.package?.name !== r.package) continue;
    const what = [r.rules.join(', '), r.pathText, r.package].filter(Boolean).join(' · ');
    return { by: 'config', reason: r.reason, where: `${CONFIG_FILE} (${what})` };
  }
  return null;
}

/**
 * Separa los hallazgos activos de los ignorados.
 * texts: Map ruta → contenido (para leer los comentarios). config: resultado de parseConfig.
 */
export function applySuppressions(findings, texts, config = { rules: [] }) {
  const active = [], suppressed = [];
  const linesCache = new Map();
  const linesOf = (p) => {
    if (!linesCache.has(p)) linesCache.set(p, texts.has(p) ? texts.get(p).split('\n') : null);
    return linesCache.get(p);
  };
  for (const f of findings) {
    const s = (f.file && inlineMatch(linesOf(f.file), f)) || configMatch(config.rules, f);
    if (s) suppressed.push({ ...f, suppressed: s }); else active.push(f);
  }
  return { active, suppressed };
}
