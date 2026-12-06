// Interfaz de RepoShield: navegación, progreso, informe, filtros y exportación.
import { SEVERITY, SEV_KEYS, STANDARDS, STD_KEYS, classify } from './owasp.js';
import { gauge, donut, categoryBars, scoreLine, attachTooltips, esc } from './charts.js';
import { scans, diffKeys, PER_TARGET } from './history.js';
import { parseTypes } from './scanner.js';
import { parseRepoInput, parseTarget } from './github.js';
import { toSarif } from './sarif.js';
import { ecosystemLabel } from './deps.js';
import { explainFor, termFor, whatOf, LANG_LABEL, CHECK } from './explain.js';
import { lang, saveLang, t, num } from './i18n.js';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const SEV_ICON = { critical: 'i-octagon', high: 'i-alert', medium: 'i-circle-alert', low: 'i-circle-minus', info: 'i-info' };
const icon = (id, cls = 'ico') => `<svg class="${cls}" aria-hidden="true"><use href="#${id}"/></svg>`;

const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch { return false; } },
};

let worker = null;
let report = null;
const filters = { sev: new Set(SEV_KEYS), cat: '', q: '' };
let std = 'web'; // lista OWASP con la que se muestra el informe: web | api | mobile
const catsOf = () => STANDARDS[std].cats;
const catLabel = (code) => (code === 'OTRO' ? '' : `${code} · `);

/** Informes guardados antes de existir las listas API/Móvil: completa la clasificación. */
function ensureStd(r) {
  r.suppressed ||= [];
  r.aside ||= [];
  for (const f of [...r.findings, ...r.suppressed, ...r.aside]) f.std ||= classify(f);
  if (!r.summary.byStd) {
    r.summary.byStd = Object.fromEntries(STD_KEYS.map((k) => [k, {}]));
    for (const f of r.findings) for (const k of STD_KEYS) {
      const c = (r.summary.byStd[k][f.std[k]] ||= Object.fromEntries(SEV_KEYS.map((x) => [x, 0])));
      c[f.sev]++;
    }
  }
}

// ───────── Navegación ─────────
const VIEWS = ['home', 'progress', 'error', 'report', 'guide', 'history'];
function show(view) {
  for (const v of VIEWS) $(`#view-${v}`).hidden = v !== view;
  $$('[data-nav]').forEach((a) => a.classList.toggle('active', a.dataset.nav === view));
  window.scrollTo({ top: 0 });
}

function route() {
  const h = location.hash;
  if (h.startsWith('#/guia')) { renderGuide(); show('guide'); }
  else if (h.startsWith('#/historial')) { renderScans(); show('history'); }
  else if (h.startsWith('#/informe') && report) show('report');
  else if (!$('#view-progress').hidden && worker) { /* seguir mostrando progreso */ }
  else {
    renderHistory(); show('home');
  }
}
window.addEventListener('hashchange', route);

// ───────── Tipo de proyecto ─────────
const TYPE_KEYS = ['web', 'api', 'mobile'];
const TYPE_LABEL = { web: 'Web', api: 'API', mobile: t('Móvil', 'Mobile') };
const typesLabel = (types) => types.map((t) => TYPE_LABEL[t]).join(' + ');
// El tipo no se pregunta: lo decide el análisis leyendo el código, y el informe deja cambiarlo.
/** Lista OWASP con la que se abre un informe: la detectada si está entre los tipos elegidos. */
function defaultStd(meta) {
  const types = meta.types || [meta.profile?.std || 'web'];
  return types.includes(meta.profile?.std) ? meta.profile.std : types[0];
}

// ───────── Carpeta local (app de escritorio) ─────────
// La entrada de una carpeta es "local:<ruta>". La app de escritorio solo deja leer carpetas que el
// usuario ha elegido en el diálogo; en esta sesión se recuerdan, y las del historial se vuelven a pedir.
const desktop = window.reposhieldDesktop || null;
const folders = new Map();
async function localFolder(path) {
  if (folders.has(path)) return folders.get(path);
  const f = await desktop?.pickFolder(path || undefined, lang);
  if (f) folders.set(f.path, f);
  return f || null;
}

// ───────── Análisis ─────────
/** types: tipos marcados por el usuario; null = detectarlo por los archivos del repositorio. */
async function startScan(input, types = null, overrides = {}) {
  input = input.trim();
  if (!input) return;
  lastRun = { input, types, overrides };
  rememberInput(input);
  let local = null, site;
  if (input.startsWith('local:')) {
    if (!desktop) { showError(t('Las carpetas locales solo se pueden analizar en la app de escritorio.', 'Local folders can only be scanned in the desktop app.'), t('Abre RepoShield con «npm start» o analiza el repositorio de GitHub.', 'Open RepoShield with “npm start” or scan the GitHub repository.')); return; }
    local = await localFolder(input.slice(6));
    if (!local) return; // diálogo cancelado
    input = `local:${local.path}`;
  } else if (desktop && !parseRepoInput(input) && /^(https?:\/\/)?[\w-]+(\.[\w-]+)+/i.test(input)) {
    // La CSP de la app de escritorio no deja que la página lea otras webs: la lee la app y se la pasa al análisis
    site = await desktop.readSite(/^https?:\/\//i.test(input) ? input : `https://${input}`);
  }
  if (worker) worker.terminate();
  worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });

  $$('#steps li').forEach((li) => li.classList.remove('active', 'done'));
  $('#pbar-fill').style.width = '0%';
  $('#progress-title').textContent = `${t('Analizando', 'Scanning')} ${local ? local.name : input.replace(/^https?:\/\/(www\.)?github\.com\//, '')}`;
  $('#progress-detail').textContent = t('Preparando el análisis…', 'Preparing the scan…');
  show('progress');
  if (location.hash !== '#/analizando') history.pushState(null, '', '#/analizando');

  const token = $('#token-input').value.trim();
  try { sessionStorage.setItem('rs-token', token); } catch { /* sin almacenamiento */ }

  worker.onmessage = ({ data }) => {
    if (data.type === 'progress') {
      const order = ['repo', 'download', 'analyze', 'deps', 'report'];
      const idx = order.indexOf(data.step);
      $$('#steps li').forEach((li, i) => { li.classList.toggle('done', i < idx); li.classList.toggle('active', i === idx); });
      $('#pbar-fill').style.width = `${data.pct}%`;
      $('.pbar').setAttribute('aria-valuenow', data.pct);
      $('#progress-detail').textContent = data.detail || '';
    } else if (data.type === 'done') {
      worker.terminate(); worker = null;
      // La otra versión del informe (con o sin los tipos añadidos) solo se guarda en memoria
      altReport = data.result.alt || null;
      delete data.result.alt;
      showResult(data.result, input);
    } else if (data.type === 'error') {
      worker.terminate(); worker = null;
      showError(data.message, data.hint, data.code);
    }
  };
  worker.onerror = (e) => {
    worker = null;
    showError(t('Error inesperado en el analizador', 'Unexpected error in the scanner'), e.message || t('Recarga la página e inténtalo de nuevo.', 'Reload the page and try again.'));
  };
  worker.postMessage({
    type: 'scan', input, token, local, site, lang,
    options: { includeTests: $('#include-tests').checked, osv: $('#osv-check').checked, maxFiles: Number($('#max-files').value), types, ...overrides },
  });
}

// Errores que se arreglan con un token: límite de consultas, token caducado o repositorio privado
const TOKEN_ERRORS = new Set(['rate-limit', 'bad-token', 'not-found']);
let lastRun = null; // el último análisis, para repetirlo con el token pegado en la pantalla de error
function showError(title, hint, code) {
  $('#error-title').textContent = title;
  $('#error-hint').textContent = hint;
  $('#token-fix').hidden = !TOKEN_ERRORS.has(code) || !lastRun;
  $('#token-retry').value = '';
  if (!$('#token-fix').hidden) tokenSteps(parseTarget(lastRun.input), code);
  show('error');
}
/**
 * El enlace abre la página de GitHub para crear el token ya rellena (nombre, descripción, 30 días, solo lectura
 * del contenido). GitHub no deja elegir el repositorio por URL: el paso 2 dice cuál marcar si es privado.
 * El propietario (target_name) solo se rellena si el repositorio parece privado: con el de otra persona,
 * GitHub responde que no encuentra ese propietario.
 */
function tokenSteps(target, code) {
  const repo = target && `${target.owner}/${target.repo}`;
  const q = new URLSearchParams({ name: 'RepoShield', description: repo ? t(`Solo lectura para que RepoShield analice ${repo}`, `Read-only access for RepoShield to scan ${repo}`) : t('Solo lectura para RepoShield', 'Read-only access for RepoShield'), expires_in: '30', contents: 'read' });
  if (repo && code === 'not-found') q.set('target_name', target.owner);
  $('#token-link').href = `https://github.com/settings/personal-access-tokens/new?${q}`;
  $('#token-step2').textContent = repo && code === 'not-found'
    ? t(`Si ${repo} es privado: en «Repository access» elige «Only select repositories» y marca ${target.repo}. Después pulsa «Generate token».`, `If ${repo} is private: under “Repository access” choose “Only select repositories” and tick ${target.repo}. Then press “Generate token”.`)
    : t('Deja «Public repositories» en «Repository access» y pulsa «Generate token». Caduca en 30 días y solo permite leer.', 'Leave “Public repositories” under “Repository access” and press “Generate token”. It expires in 30 days and can only read.');
}
$('#token-fix').addEventListener('submit', (e) => {
  e.preventDefault();
  const token = $('#token-retry').value.trim();
  if (!token || !lastRun) return;
  $('#token-input').value = token; // el mismo campo de «Opciones avanzadas»: startScan lo guarda en la pestaña
  startScan(lastRun.input, lastRun.types, lastRun.overrides);
});

let altReport = null;
function showResult(r, input) {
  report = r;
  report.meta.input = input;
  report.meta.lang = lang;
  saveHistory(report);
  store.set('rs-last', report);
  if (!report.meta.historyId) keepScan(report); // un informe ya guardado (cambiar de tipos y volver) no se repite
  std = defaultStd(report.meta);
  renderReport();
  location.hash = '#/informe';
  show('report');
}
/** Cambia a la otra versión del informe (con o sin los tipos detectados): sin consultas si sigue en memoria. */
function switchTypes(types) {
  const { meta } = report;
  const same = (a, b) => a.length === b.length && a.every((t) => b.includes(t));
  if (altReport && altReport.meta.sha === meta.sha && same(altReport.meta.types, types)) {
    const next = altReport;
    altReport = report; // para poder volver atrás
    showResult(next, meta.input);
  } else {
    startScan(meta.input, types, { maxFiles: meta.maxFiles ?? Number($('#max-files').value), exactTypes: true });
  }
}

$('#scan-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('#scan-form button[type=submit]');
  if (btn.disabled) return;
  startScan($('#repo-input').value, null);
});
if (desktop) {
  // En el escritorio no se analizan webs publicadas (su CSP solo deja conectar con GitHub y OSV.dev)
  $('#home-lead').textContent = t('Elige una carpeta de tu equipo o pega la dirección de un repositorio de GitHub o de una web. Revisamos el código, la configuración y las librerías, y te explicamos cada problema en lenguaje claro y cómo solucionarlo.',
    'Choose a folder on your computer or paste the address of a GitHub repository or a website. We check the code, the configuration and the libraries, and explain each problem in plain language along with how to fix it.');
  $('#flow-folder').hidden = false;
  $('#desktop-note').hidden = true; // ya estás en ella
  $('#folder-pick').hidden = false;
  $('#folder-btn').addEventListener('click', () => startScan('local:', null));
}
$$('[data-example]').forEach((b) => b.addEventListener('click', () => {
  const types = b.dataset.types.split(',');
  $('#repo-input').value = b.dataset.example;
  startScan(b.dataset.example, types);
}));
// El desplegable de la portada: el buscador sube (o baja) deslizándose en lugar de saltar
$('#more > summary').addEventListener('click', (e) => {
  if (!document.startViewTransition || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  e.preventDefault();
  document.startViewTransition(() => { $('#more').open = !$('#more').open; });
});
$('#cancel-btn').addEventListener('click', () => { if (worker) worker.terminate(); worker = null; location.hash = '#/'; route(); });

// ───────── Historial ─────────
function saveHistory(r) {
  const h = store.get('rs-history', []).filter((x) => x.target !== r.meta.target);
  h.unshift({ target: r.meta.target, input: r.meta.input, types: r.meta.types || null, score: r.summary.score, grade: r.summary.grade, verdict: r.summary.verdict, bySev: r.summary.bySev, date: r.meta.scannedAt });
  store.set('rs-history', h.slice(0, 8));
}

function renderHistory() {
  const h = store.get('rs-history', []);
  $('#history').hidden = !h.length;
  // reposhield-ignore-next-line xss-innerhtml -- plantilla propia: todo lo que viene del repo o de OSV pasa por esc()
  $('#history-list').innerHTML = h.slice(0, 4).map((x) => `
    <li><button class="hist-item" data-input="${esc(x.input)}" data-types="${esc((x.types || []).join(','))}" title="${t('Volver a analizar', 'Scan again')} ${esc(x.target)}">
      <span class="grade grade-${esc(x.grade)}">${esc(x.grade)}</span>
      <span class="hist-name">${esc(x.target.split('/').pop() || x.target)}<small>${x.types ? `${esc(typesLabel(x.types))} · ` : ''}${new Date(x.date).toLocaleDateString(lang)}</small></span>
    </button></li>`).join('');
  $$('.hist-item').forEach((b) => b.addEventListener('click', () => {
    const types = b.dataset.types ? b.dataset.types.split(',') : null;
    if (!b.dataset.input.startsWith('local:')) $('#repo-input').value = b.dataset.input;
    startScan(b.dataset.input, types);
  }));
}

// ───────── Historial completo: cada informe, para ver la evolución (js/history.js) ─────────
let scanList = [];
let histTarget = null;
async function keepScan(r) {
  try {
    r.meta.historyId = await scans.add(r);
    if (report === r) store.set('rs-last', r);
  } catch { /* sin IndexedDB (p. ej. navegación privada) no hay historial, y nada más cambia */ }
  refreshScans();
}
/** Enseña el enlace del menú si hay algo guardado, y «Evolución» en el informe si este proyecto tiene otros análisis. */
async function refreshScans() {
  try { scanList = await scans.list(); } catch { scanList = []; }
  $('#nav-history').hidden = !scanList.length;
  const btn = $('#history-btn');
  if (btn && report) btn.hidden = !scanList.some((x) => x.target === report.meta.target && x.id !== report.meta.historyId);
}

async function renderScans() {
  await refreshScans();
  const view = $('#view-history');
  const targets = [...new Set(scanList.map((x) => x.target))].reverse(); // el más reciente primero
  if (!targets.length) {
    // reposhield-ignore-next-line xss-innerhtml -- texto propio
    view.innerHTML = `<div class="card empty-history"><h1>${t('Historial', 'History')}</h1><p class="muted">${t('Aún no hay análisis guardados.', 'There are no saved scans yet.')}</p><a class="btn btn-primary" href="#/">${icon('i-search')} ${t('Analizar un proyecto', 'Scan a project')}</a></div>`;
    return;
  }
  if (!targets.includes(histTarget)) histTarget = report && targets.includes(report.meta.target) ? report.meta.target : targets[0];
  const list = scanList.filter((x) => x.target === histTarget);
  const when = (d) => new Date(d).toLocaleString(lang, { dateStyle: 'short', timeStyle: 'short' });
  const rows = list.map((x, i) => ({ ...x, prev: list[i - 1] })).reverse();
  const delta = (x) => {
    if (!x.prev) return '';
    const d = x.score - x.prev.score;
    return d ? `<span class="delta ${d > 0 ? 'up' : 'down'}">${d > 0 ? '+' : '−'}${Math.abs(d)}</span>` : '<span class="delta">=</span>';
  };
  const changes = (x) => {
    if (!x.prev) return `<span class="muted">${t('primer análisis', 'first scan')}</span>`;
    const { fixed, added } = diffKeys(x.prev.keys, x.keys);
    return [fixed ? `<span class="chg fixed">${icon('i-check')} ${t(`${fixed} arreglado(s)`, `${fixed} fixed`)}</span>` : '',
      added ? `<span class="chg added">${icon('i-alert')} ${t(`${added} nuevo(s)`, `${added} new`)}</span>` : '',
      !fixed && !added ? `<span class="muted">${t('sin cambios', 'no changes')}</span>` : ''].join(' ');
  };
  // reposhield-ignore-next-line xss-innerhtml -- plantilla propia: todo lo que viene del repo o de OSV pasa por esc()
  view.innerHTML = `
    <div class="report-head">
      <div>
        <p class="eyebrow">${t('Historial de análisis', 'Scan history')}</p>
        <h1>${esc(histTarget)}</h1>
        <p class="muted">${t(`${list.length} análisis, guardados en este equipo.`, `${list.length} scans, kept on this device.`)}</p>
      </div>
      <div class="report-actions">
        <button class="btn btn-ghost" id="scans-clear" type="button" title="${t('Borra todos los análisis guardados de todos los proyectos', 'Deletes every saved scan of every project')}">${icon('i-trash')} ${t('Borrar todo el historial', 'Clear all history')}</button>
      </div>
    </div>
    ${targets.length > 1 ? `<div class="std-switch hist-targets" role="radiogroup" aria-label="${t('Proyecto', 'Project')}">${targets.map((x) => `<button role="radio" class="std-opt" data-target="${esc(x)}" aria-checked="${x === histTarget}">${esc(x)}</button>`).join('')}</div>` : ''}
    <section class="card">
      <h2>${t('Puntuación en el tiempo', 'Score over time')}</h2>
      ${scoreLine(list.map((x) => ({ score: x.score, grade: x.grade, label: when(x.date) })))}
    </section>
    <section class="card">
      <h2>${t('Cada análisis', 'Each scan')}</h2>
      <div class="table-wrap"><table class="scans">
        <thead><tr><th>${t('Fecha', 'Date')}</th><th>${t('Nota', 'Grade')}</th><th>${t('Puntuación', 'Score')}</th><th>${t('Graves', 'Serious')}</th><th>${t('Cambios', 'Changes')}</th><th><span class="sr-only">${t('Acciones', 'Actions')}</span></th></tr></thead>
        <tbody>${rows.map((x) => `<tr${x.id === report?.meta.historyId ? ' class="current"' : ''}>
          <td>${when(x.date)}</td>
          <td><span class="grade grade-${esc(x.grade)}">${esc(x.grade)}</span></td>
          <td><b>${Number(x.score)}</b> ${delta(x)}</td>
          <td>${['critical', 'high', 'medium'].map((k) => x.bySev[k] ? `<span class="mini sev-${k}" title="${SEVERITY[k].label}">${icon(SEV_ICON[k])}${Number(x.bySev[k])}</span>` : '').join('') || '<span class="muted">0</span>'}</td>
          <td>${changes(x)}</td>
          <td class="acts"><button class="btn btn-ghost btn-sm scan-open" data-id="${x.id}" type="button" title="${t('Abre el informe completo de este análisis', 'Opens the full report of this scan')}">${t('Ver informe', 'View report')}</button><button class="btn btn-ghost btn-sm scan-del" data-id="${x.id}" type="button" aria-label="${t('Borrar este análisis', 'Delete this scan')}" title="${t('Borrar este análisis', 'Delete this scan')}">${icon('i-trash')}</button></td>
        </tr>`).join('')}</tbody>
      </table></div>
    </section>`;
  attachTooltips(view);
  $$('.hist-targets .std-opt').forEach((b) => b.addEventListener('click', () => { histTarget = b.dataset.target; renderScans(); }));
  $$('.scan-open').forEach((b) => b.addEventListener('click', async () => {
    const id = Number(b.dataset.id);
    const r = await scans.get(id);
    if (!r) return renderScans();
    r.meta.historyId = id;
    report = r; altReport = null;
    store.set('rs-last', report);
    std = defaultStd(report.meta);
    renderReport();
    location.hash = '#/informe';
  }));
  $$('.scan-del').forEach((b) => b.addEventListener('click', async () => { await scans.remove(Number(b.dataset.id)); renderScans(); }));
  $('#scans-clear').addEventListener('click', async () => {
    if (!confirm(t('¿Borrar todos los análisis guardados?', 'Delete every saved scan?'))) return;
    await scans.clear();
    renderScans();
  });
}

// Lo escrito en el buscador se recuerda aunque el análisis falle (p. ej. por el límite de GitHub),
// y el navegador lo sugiere al escribir o al pulsar en el campo (datalist, sin interfaz propia)
const RECENT = 'rs-recent';
function rememberInput(input) {
  if (input.startsWith('local:')) return; // las carpetas se vuelven a elegir con el diálogo
  store.set(RECENT, [input, ...store.get(RECENT, []).filter((x) => x !== input)].slice(0, 12));
  renderRecent();
}
function renderRecent() {
  const list = $('#recent-inputs');
  list.replaceChildren(...store.get(RECENT, []).map((x) => Object.assign(document.createElement('option'), { value: x })));
}
renderRecent();

$('#clear-history').addEventListener('click', () => {
  if (!confirm(t('¿Borrar la lista de análisis recientes? Esto no se puede deshacer.', 'Clear the list of recent scans? This cannot be undone.'))) return;
  try { localStorage.removeItem('rs-history'); localStorage.removeItem(RECENT); } catch { /* sin almacenamiento */ }
  renderRecent();
  renderHistory();
  $('#repo-input').focus();
});

// ───────── Informe ─────────
// "3 (1 en tu código y 2 en librerías)"
function where(sev) {
  const all = report.findings.filter((f) => f.sev === sev);
  const dep = all.filter((f) => f.rule === 'dep-vulnerable').length;
  const code = all.length - dep;
  if (!dep) return `${code}`;
  if (!code) return t(`${dep} (en librerías)`, `${dep} (in libraries)`);
  return t(`${all.length} (${code} en tu código y ${dep} en librerías)`, `${all.length} (${code} in your code and ${dep} in libraries)`);
}
const VERDICT = {
  pass: { title: t('Sin vulnerabilidades graves', 'No serious vulnerabilities'), icon: 'i-shield-check', text: (s) => s.bySev.medium
    ? t(`No hay problemas críticos ni altos. Hay ${where('medium')} punto(s) de gravedad media que conviene revisar.`, `No critical or high problems. There are ${where('medium')} medium-severity issue(s) worth reviewing.`)
    : t('No hemos encontrado problemas críticos, altos ni medios. ¡Buen trabajo!', 'We found no critical, high or medium problems. Good job!') },
  warn: { title: t('Revisar antes de publicar', 'Review before publishing'), icon: 'i-alert', text: () => t(`Hay ${where('high')} problema(s) de gravedad alta. Corrígelos antes de poner el proyecto en producción.`, `There are ${where('high')} high-severity problem(s). Fix them before putting the project into production.`) },
  fail: { title: t('No apto todavía', 'Not ready yet'), icon: 'i-octagon', text: () => t(`Hay ${where('critical')} problema(s) crítico(s): pueden aprovecharse fácilmente. Empieza por ellos.`, `There are ${where('critical')} critical problem(s): they are easy to exploit. Start with them.`) },
};

/** «Qué hacer ahora»: lo hallado resumido en pasos, de lo urgente a lo que puede esperar. */
/** Lo hallado, en tres tandas: antes de publicar, después, cuando se pueda. Lo usan la web, el Markdown y el PDF. */
function stepsOf(findings) {
  const groups = groupFindings(findings);
  const pick = (sevs) => groups.filter((g) => sevs.includes(g.sev));
  return { now: pick(['critical', 'high']), soon: pick(['medium']), later: pick(['low', 'info']), doubt: findings.some((f) => f.conf === 'low') };
}
const STEP_TITLE = { now: () => t('Corrige esto antes de publicar', 'Fix this before publishing'), soon: () => t('Después, planifica', 'Then plan'), later: () => t('Cuando puedas', 'When you can') };
const laterText = (n) => t(`${n} mejora(s) de gravedad baja o informativa. No impiden publicar, pero hacen el proyecto más difícil de atacar.`, `${n} low-severity or informational improvement(s). They do not stop you from publishing, but they make the project harder to attack.`);
const stepsOutro = (doubt) => (doubt ? t('Algunos hallazgos son dudosos (llevan la marca «Revisar a mano»): compruébalos antes de cambiar nada.', 'Some findings are uncertain (marked “Review by hand”): check them before changing anything.') : '');

function nextSteps(findings) {
  const { now, soon, later, doubt } = stepsOf(findings);
  const item = (g) => `<li><b>${esc(g.title)}</b> <span class="sev-badge sm sev-${g.sev}">${icon(SEV_ICON[g.sev])}${SEVERITY[g.sev].label}</span>${g.items.length > 1 ? ` <span class="muted">(${g.items.length}×)</span>` : ''}${g.fix?.[0] ? `<br><span class="muted">${esc(g.fix[0])}</span>` : ''}</li>`;
  const more = (list, n) => (list.length > n ? `<p class="muted small">${t(`Y ${list.length - n} más en la lista de abajo.`, `And ${list.length - n} more in the list below.`)}</p>` : '');
  const steps = [];
  if (now.length) steps.push(`<li><h3>${STEP_TITLE.now()}</h3><ul>${now.slice(0, 3).map(item).join('')}</ul>${more(now, 3)}</li>`);
  if (soon.length) steps.push(`<li><h3>${STEP_TITLE.soon()}</h3><ul>${soon.slice(0, 3).map(item).join('')}</ul>${more(soon, 3)}</li>`);
  if (later.length) steps.push(`<li><h3>${STEP_TITLE.later()}</h3><p>${laterText(later.length)}</p></li>`);
  return `<section class="card wide next-steps" aria-labelledby="next-title">
        <h2 id="next-title" class="card-title">${t('Qué hacer ahora', 'What to do now')}</h2>
        ${steps.length ? `<ol class="next-list">${steps.join('')}</ol>
        ${doubt ? `<p class="muted small">${stepsOutro(doubt)}</p>` : ''}`
    : `<p>${t('No hay nada que corregir. Vuelve a analizar cuando cambies el código o añadas librerías.', 'There is nothing to fix. Scan again when you change the code or add libraries.')}</p>`}
      </section>`;
}

// ───────── «Arréglalo con tu IA»: un prompt para el asistente del editor ─────────
/** Dónde está el comprobador (tools/check.mjs): en la app de escritorio, su ruta real; en la web, la carpeta de RepoShield. */
async function checkerInfo() {
  const p = await desktop?.checkerPaths?.().catch(() => null);
  if (p) return { ...p, how: '' };
  const pages = location.hostname.match(/^([\w-]+)\.github\.io$/i);
  const seg = location.pathname.split('/').filter(Boolean)[0];
  const repo = pages && `https://github.com/${pages[1]}/${seg && !seg.includes('.') ? seg : `${pages[1]}.github.io`}`;
  return {
    check: '<RepoShield>/tools/check.mjs', mcp: '<RepoShield>/tools/mcp.mjs',
    how: repo ? t(`<RepoShield> es una copia de RepoShield en mi equipo: si no la tengo, descárgala con «git clone ${repo}».`, `<RepoShield> is a copy of RepoShield on my computer: if I do not have one, get it with “git clone ${repo}”.`)
      : t('<RepoShield> es la carpeta de RepoShield en mi equipo (la que tiene reposhield.sh): pregúntame dónde está.', '<RepoShield> is the RepoShield folder on my computer (the one with reposhield.sh): ask me where it is.'),
  };
}

function fixPrompt(info) {
  const { meta, summary } = report;
  const groups = groupFindings(report.findings);
  const MAX = 30;
  const list = groups.slice(0, MAX).map((g, i) => {
    const at = g.items.filter((f) => f.file).map((f) => `${f.file}${f.line ? `:${f.line}` : ''}`);
    const where = at.length ? `${at.slice(0, 5).join(', ')}${at.length > 5 ? t(` y ${at.length - 5} más`, ` and ${at.length - 5} more`) : ''}` : t('todo el proyecto', 'whole project');
    return [`${i + 1}. [${SEVERITY[g.sev].label}] ${g.title} — ${where} (${g.rule === 'dep-vulnerable' ? `${g.package.name} ${g.package.version}` : g.rule})`,
      `   ${t('Por qué importa', 'Why it matters')}: ${whatOf(g)}`,
      g.fix?.length ? `   ${t('Cómo arreglarlo', 'How to fix it')}: ${g.fix.join(' ')}` : ''].filter(Boolean).join('\n');
  });
  if (groups.length > MAX) list.push(t(`… y ${groups.length - MAX} más: el comprobador los lista todos.`, `… and ${groups.length - MAX} more: the checker lists them all.`));
  const target = meta.kind === 'web' ? meta.url : '.';
  const flags = `${meta.types?.length ? ` --types ${meta.types.join(',')}` : ''} --lang ${lang}`;
  const app = desktop ? t('la app de escritorio de RepoShield', 'the RepoShield desktop app') : `${location.origin}${location.pathname}`;
  return [
    t(`Ayúdame a corregir los problemas de seguridad que RepoShield ha encontrado en este proyecto (${meta.target}${meta.branch ? `, rama ${meta.branch}` : ''}). RepoShield analiza el código según el OWASP Top 10 (${app}). Nota actual: ${summary.score}/100 (${summary.grade}).`,
      `Help me fix the security problems RepoShield found in this project (${meta.target}${meta.branch ? `, branch ${meta.branch}` : ''}). RepoShield checks code against the OWASP Top 10 (${app}). Current score: ${summary.score}/100 (${summary.grade}).`),
    meta.site ? t(`La web publicada es ${meta.site.url}. Lo que solo depende de ella (HTTPS, cabeceras, CSP) se arregla en el alojamiento: dime qué cambiar allí.`, `The published website is ${meta.site.url}. Whatever depends only on it (HTTPS, headers, CSP) is fixed in the hosting: tell me what to change there.`) : '',
    '', t('Corrígelos en este orden, de uno en uno:', 'Fix them in this order, one at a time:'), '', ...list, '',
    t('Al corregir:', 'While fixing:'),
    t('- Haz el cambio más pequeño que resuelva cada problema sin cambiar lo que hace la aplicación.', '- Make the smallest change that solves each problem without changing what the application does.'),
    t('- Si una clave o contraseña ya estaba en un commit, quitarla del código no basta: dime cuáles tengo que revocar y generar de nuevo. No escribas secretos en el chat.', '- If a key or password was already committed, removing it from the code is not enough: tell me which ones I must revoke and regenerate. Do not write secrets in the chat.'),
    t('- Si crees que un hallazgo es un falso positivo, explícame por qué y, si estoy de acuerdo, márcalo con el comentario «reposhield-ignore-next-line <regla> -- motivo» en la línea anterior.', '- If you think a finding is a false positive, explain why and, if I agree, mark it with the comment “reposhield-ignore-next-line <rule> -- reason” on the line before it.'),
    t('- Si algo solo se puede comprobar a mano (configuración del servidor, permisos), dímelo en lugar de inventar un arreglo.', '- If something can only be checked by hand (server configuration, permissions), tell me instead of inventing a fix.'),
    '', t('Comprueba tu trabajo con el comprobador de RepoShield, que hace el mismo análisis sin navegador (necesita Node 18 o posterior). Ejecútalo en la carpeta del proyecto:', 'Check your work with RepoShield’s checker, which runs the same scan without a browser (it needs Node 18 or later). Run it in the project folder:'),
    `  node "${info.check}" ${target}${flags}`,
    t('Lista lo que queda y sale con código 1 mientras quede algún problema crítico o alto. Repite hasta que salga con 0.', 'It lists what remains and exits with code 1 while any critical or high problem remains. Repeat until it exits with 0.'),
    info.how,
    t('Si tu editor admite MCP, puedes usar en su lugar este servidor y su herramienta reposhield_check, con la ruta absoluta del proyecto:', 'If your editor supports MCP, you can use this server and its reposhield_check tool instead, with the absolute path of the project:'),
    `  {"mcpServers": {"reposhield": {"command": "node", "args": ["${info.mcp}", "--lang", "${lang}"]}}}`,
    '', t(`Al terminar, resume qué has cambiado y qué tengo que hacer yo a mano. Después volveré a analizar el proyecto en RepoShield para confirmarlo.`, `When you finish, summarize what you changed and what I must do by hand. Then I will scan the project again in RepoShield to confirm it.`),
  ].filter((l, i, a) => l !== '' || a[i - 1] !== '').join('\n');
}

async function openFixPrompt() {
  const box = $('#prompt-text');
  box.value = fixPrompt(await checkerInfo());
  $('#prompt-dialog').showModal();
  await copyPrompt();
  box.scrollTop = 0; box.setSelectionRange(0, 0);
}
async function copyPrompt() {
  const box = $('#prompt-text');
  let ok = false;
  try { await navigator.clipboard.writeText(box.value); ok = true; } catch {
    box.select(); ok = document.execCommand('copy'); // la app de escritorio deniega el permiso del portapapeles
  }
  $('#prompt-status').textContent = ok ? t('Copiado. Pégalo en el asistente de IA de tu editor.', 'Copied. Paste it into your editor’s AI assistant.') : t('No se pudo copiar: selecciónalo y cópialo a mano.', 'It could not be copied: select it and copy it by hand.');
}
$('#prompt-copy').addEventListener('click', copyPrompt);
$('#prompt-close').addEventListener('click', () => $('#prompt-dialog').close());

function renderReport({ keep = false } = {}) {
  ensureStd(report);
  const { meta, summary } = report;
  const v = VERDICT[summary.verdict];
  if (!keep) { filters.sev = new Set(SEV_KEYS); filters.q = ''; }
  filters.cat = '';
  const S = STANDARDS[std];
  const types = meta.types || [meta.profile?.std || 'web'];
  $('#nav-report').hidden = false;

  const metaBits = [
    meta.kind === 'local' ? `${icon('i-folder')} ${t('Carpeta local', 'Local folder')}${meta.sha ? ` · ${t('rama', 'branch')} <b>${esc(meta.branch)}</b> · ${t('último commit', 'latest commit')} <code>${esc(meta.sha.slice(0, 7))}</code>` : ''}`
      : meta.kind === 'github' ? `${icon('i-repo')} ${t('Rama', 'Branch')} <b>${esc(meta.branch)}</b> · commit <code>${esc(meta.sha.slice(0, 7))}</code>` : `${icon('i-link')} Web`,
    `${icon('i-file')} ${t(`${meta.scannedFiles} archivos analizados`, `${meta.scannedFiles} files scanned`)}`,
    meta.deps ? `${icon('i-package')} ${meta.depsSkipped ? t(`${meta.deps} librerías sin consultar`, `${meta.deps} libraries not looked up`) : t(`${meta.deps} librerías revisadas`, `${meta.deps} libraries checked`)}` : '',
    `${icon('i-cpu')} ${t('Análisis en', 'Scanned in')} ${(meta.durationMs / 1000).toFixed(1)} s`,
  ].filter(Boolean);

  // reposhield-ignore-next-line xss-innerhtml -- plantilla propia: todo lo que viene del repo o de OSV pasa por esc()
  $('#view-report').innerHTML = `
    <div class="report-head">
      <div>
        <p class="eyebrow">${t('Informe de seguridad', 'Security report')} · ${new Date(meta.scannedAt).toLocaleString(lang)}</p>
        <h1>${meta.url ? `<a href="${esc(meta.url)}" target="_blank" rel="noopener noreferrer">${esc(meta.target)} ${icon('i-external')}</a>` : esc(meta.target)}</h1>
        ${meta.description ? `<p class="muted">${esc(meta.description)}</p>` : ''}
        <ul class="meta-list">${metaBits.map((b) => `<li>${b}</li>`).join('')}</ul>
      </div>
      <div class="report-actions">
        <button class="btn btn-ghost" id="rescan">${icon('i-history')} ${t('Volver a analizar', 'Scan again')}</button>
        <a class="btn btn-ghost" id="history-btn" href="#/historial" hidden title="${t('Cómo ha cambiado este proyecto en tus análisis anteriores', 'How this project changed across your earlier scans')}">${icon('i-trend')} ${t('Evolución', 'Evolution')}</a>
        <button class="btn btn-ghost" id="export-md">${icon('i-download')} Markdown</button>
        <button class="btn btn-ghost" id="export-json">${icon('i-download')} JSON</button>
        <button class="btn btn-ghost" id="export-sarif" title="${t('Formato estándar de seguridad: súbelo a GitHub y los hallazgos salen en la pestaña Security y en los pull requests', 'Standard security format: upload it to GitHub and the findings show in the Security tab and in pull requests')}">${icon('i-download')} SARIF</button>
        <button class="btn btn-ghost" id="print">${icon('i-print')} PDF</button>
        ${report.findings.length ? `<button class="btn btn-primary fix-prompt" type="button" title="${t('Copia un prompt para el asistente de IA de tu editor: arregla los problemas y los comprueba con RepoShield', 'Copy a prompt for your editor’s AI assistant: it fixes the problems and checks them with RepoShield')}">${icon('i-bulb')} ${t('Arréglalo con tu IA', 'Fix it with your AI')}</button>` : ''}
      </div>
    </div>

    ${notices(meta)}

    ${types.length > 1 ? `<div class="std-bar">
      <p class="muted small">${t('Clasificar según', 'Classify by')}</p>
      <div class="std-switch" role="radiogroup" aria-label="${t('Lista OWASP del informe', 'OWASP list for the report')}">
        ${types.map((k) => `<button role="radio" class="std-opt" data-std="${k}" aria-checked="${k === std}" title="${esc(STANDARDS[k].title)}">${esc(STANDARDS[k].label)}</button>`).join('')}
      </div>
    </div>` : ''}

    <div class="summary-grid">
      <section class="card verdict verdict-${summary.verdict}" aria-labelledby="verdict-title">
        ${gauge(summary.score, summary.grade, summary.verdict)}
        <h2 id="verdict-title">${icon(v.icon)} ${v.title}</h2>
        <p>${v.text(summary)}</p>
      </section>
      <section class="card" aria-labelledby="sev-title">
        <h2 id="sev-title" class="card-title">${t('Por gravedad', 'By severity')}</h2>
        <div class="donut-wrap">
          ${donut(summary.bySev)}
          <ul class="legend">${SEV_KEYS.map((k) => `
            <li><button class="legend-item" data-sev="${k}" aria-pressed="true" data-tip="${esc(SEVERITY[k].plain)}" aria-description="${esc(SEVERITY[k].plain)}">
              <span class="legend-label"><span class="sev-badge sev-${k}">${icon(SEV_ICON[k])}${SEVERITY[k].label}</span></span>
              <b class="legend-count">${summary.bySev[k]}</b>
            </button></li>`).join('')}</ul>
        </div>
      </section>
      <details class="card wide scope">
        <summary>${icon('i-info')} ${t('Qué cubre este análisis', 'What this scan covers')}</summary>
        ${scopeHtml(meta)}
      </details>
      ${nextSteps(report.findings)}
      <details class="card wide cat-card">
        <summary id="cat-title" class="card-title">${t('Por categoría', 'By category')} · ${esc(S.title)}</summary>
        ${categoryBars(summary.byStd[std], S.cats)}
      </details>
    </div>

    <section class="findings-section" aria-labelledby="findings-title">
      <div class="findings-head">
        <h2 id="findings-title">${t('Problemas encontrados', 'Problems found')}</h2>
        <div class="toolbar">
          <div class="input-wrap small">${icon('i-search')}<input id="f-search" type="search" placeholder="${t('Buscar por archivo o texto…', 'Search by file or text…')}" aria-label="${t('Buscar en los hallazgos', 'Search the findings')}"></div>
          <select id="f-cat" aria-label="${t('Filtrar por categoría', 'Filter by category')}">
            <option value="">${t('Todas las categorías', 'All categories')}</option>
            ${Object.entries(S.cats).filter(([c]) => c !== 'OTRO' || summary.byStd[std].OTRO).map(([c, o]) => `<option value="${c}">${catLabel(c)}${esc(o.name)}</option>`).join('')}
          </select>
        </div>
      </div>
      <p id="f-count" class="muted"></p>
      <div id="findings"></div>
    </section>

    ${asideHtml(report.aside)}
    ${suppressedHtml(report.suppressed, meta)}`;

  attachTooltips($('#view-report'));
  $('#rescan').addEventListener('click', () => startScan(meta.input, meta.typesAuto ? null : meta.types));
  $('#scan-all')?.addEventListener('click', () => startScan(meta.input, meta.typesAuto ? null : meta.types, { maxFiles: 0 }));
  $('#switch-types')?.addEventListener('click', (e) => switchTypes(e.currentTarget.dataset.types.split(',')));
  $('#export-json').addEventListener('click', exportJSON);
  $('#export-sarif').addEventListener('click', exportSARIF);
  refreshScans();
  $('#export-md').addEventListener('click', exportMarkdown);
  $$('.fix-prompt').forEach((b) => b.addEventListener('click', openFixPrompt));
  $('#print').addEventListener('click', () => window.print());
  $$('.legend-item').forEach((b) => b.addEventListener('click', () => {
    const k = b.dataset.sev;
    if (filters.sev.has(k)) filters.sev.delete(k); else filters.sev.add(k);
    b.setAttribute('aria-pressed', filters.sev.has(k));
    renderFindings();
  }));
  $$('.catrow').forEach((b) => b.addEventListener('click', () => {
    filters.cat = filters.cat === b.dataset.cat ? '' : b.dataset.cat;
    $('#f-cat').value = filters.cat;
    $$('.catrow').forEach((x) => x.classList.toggle('selected', x.dataset.cat === filters.cat));
    renderFindings();
    $('#findings-title').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }));
  $('#f-cat').addEventListener('change', (e) => {
    filters.cat = e.target.value;
    $$('.catrow').forEach((x) => x.classList.toggle('selected', x.dataset.cat === filters.cat));
    renderFindings();
  });
  $$('.std-opt[data-std]', $('#view-report')).forEach((b) => b.addEventListener('click', () => {
    if (b.dataset.std === std) return;
    std = b.dataset.std;
    renderReport({ keep: true });
    $('#view-report .std-opt[aria-checked="true"]')?.focus();
  }));
  $('#f-search').value = filters.q;
  $('#f-search').addEventListener('input', (e) => { filters.q = e.target.value.toLowerCase(); renderFindings(); });
  $$('.legend-item').forEach((b) => b.setAttribute('aria-pressed', filters.sev.has(b.dataset.sev)));
  requestAnimationFrame(() => $('.gauge-fill')?.classList.add('go'));
  renderFindings();
}

const cappedNote = (meta) => t(`No se han analizado ${num(meta.cappedFiles)} archivos de código porque el repositorio supera el límite de ${num(meta.maxFiles)} archivos.`,
  `${num(meta.cappedFiles)} code files were not scanned because the repository exceeds the limit of ${num(meta.maxFiles)} files.`);
const bigNote = (meta) => t(`${meta.bigCount} archivo(s) de código no se han analizado por ser demasiado grandes (más de 400 KB); suelen ser código generado o librerías copiadas: `,
  `${meta.bigCount} code file(s) were not scanned because they are too large (over 400 KB); they are usually generated code or copied libraries: `) + `${meta.bigFiles.slice(0, 3).join(', ')}${meta.bigCount > 3 ? '…' : ''}.`;

/** De dónde salió el repositorio de una web, y si la web se pudo leer. */
function siteNote(meta) {
  const s = meta.site;
  if (!s && !meta.repoError) return null;
  if (!s) return t(`No se pudo analizar el repositorio que enlaza la web (${meta.repoError}).`, `The repository the website links to could not be scanned (${meta.repoError}).`);
  const host = new URL(s.url).host;
  const via = {
    pages: t('porque la web está en GitHub Pages', 'because the website is on GitHub Pages'),
    homepage: t('porque la web lo enlaza y el repositorio indica esa web como suya', 'because the website links to it and the repository lists that website as its own'),
    link: t('porque es el único repositorio que enlaza la web; no se ha podido confirmar que sea su código', 'because it is the only repository the website links to; it could not be confirmed that it is its code'),
  }[s.via];
  return t(`Has escrito una web (${host}). Se ha analizado su repositorio, ${meta.target}, ${via}. `, `You entered a website (${host}). Its repository, ${meta.target}, was scanned ${via}. `)
    + (s.read ? t('También se ha revisado la web publicada.', 'The published website was checked too.') : t('La web publicada no se pudo leer desde aquí.', 'The published website could not be read from here.'));
}

/** Avisos del informe. info: solo explican (van en «Qué cubre este análisis»); el resto, que pide actuar o avisa de un análisis incompleto, va arriba. */
function noticeList(meta) {
  const n = [];
  if (siteNote(meta)) n.push({ text: siteNote(meta), info: true });
  if (meta.limited) n.push(t('Análisis limitado de una web publicada: solo se revisa el HTML visible. Para un análisis completo, introduce el repositorio de GitHub.', 'Limited scan of a published website: only the visible HTML is checked. For a full scan, enter the GitHub repository.'));
  if (meta.kind === 'local') n.push({ info: true, text: meta.git
    ? t('Carpeta local: se analizan los archivos que git subiría al repositorio, incluidos los cambios sin confirmar (lo que excluye .gitignore no se mira).', 'Local folder: the files git would push to the repository are scanned, including uncommitted changes (whatever .gitignore excludes is not looked at).')
    : t('Carpeta local sin git: se analizan todos sus archivos, también los que quizá no subirías (como un .env), salvo node_modules, .git y entornos virtuales.', 'Local folder without git: all its files are scanned, including ones you might not push (such as a .env), except node_modules, .git and virtual environments.') });
  if (meta.truncated) n.push(t('El repositorio es muy grande y GitHub no devolvió la lista completa de archivos; el análisis es parcial.', 'The repository is very large and GitHub did not return the full file list; the scan is partial.'));
  // Solo los huecos reales: lo omitido a propósito (imágenes, librerías…) se cuenta en «Qué se ha analizado»
  if (meta.cappedFiles) n.push({ text: cappedNote(meta), action: `<button type="button" class="chip" id="scan-all">${t('Analizar todo', 'Scan everything')}</button>` });
  if (meta.bigCount) n.push({ text: bigNote(meta), info: true });
  if (meta.failedFiles) n.push(t(`${meta.failedFiles} archivos no se pudieron descargar.`, `${meta.failedFiles} files could not be downloaded.`));
  if (meta.depsError) n.push(meta.depsError);
  if (meta.depsSkipped) n.push(t(`No se han consultado las ${meta.deps} librerías en OSV.dev (desactivado en «Opciones avanzadas»): sus fallos conocidos no aparecen en el informe.`, `The ${meta.deps} libraries were not looked up on OSV.dev (turned off in “Advanced options”): their known flaws do not appear in the report.`));
  else if (meta.kind === 'local' && meta.deps) n.push({ info: true, text: t(`Se han consultado en OSV.dev los nombres y versiones de ${meta.deps} librerías (nada más de tu código). Si alguna es un paquete privado, desmarca «Consultar las librerías en OSV.dev» en «Opciones avanzadas».`, `The names and versions of ${meta.deps} libraries were looked up on OSV.dev (nothing else from your code). If any is a private package, untick “Look up libraries on OSV.dev” in “Advanced options”.`) });
  if (meta.configError) n.push(meta.configError);
  const and = t(' y ', ' and ');
  const what = (ts) => ts.map((d) => ({ web: t('una web', 'a website'), api: t('una API', 'an API'), mobile: t('una app móvil', 'a mobile app') }[d])).join(and);
  if (meta.addedTypes?.length) {
    const labels = meta.addedTypes.map((d) => TYPE_LABEL[d]).join(and);
    n.push({
      text: t(`Por su código, el proyecto también incluye ${what(meta.addedTypes)}: se han añadido sus problemas específicos aunque no marcaste ${labels}.`, `Judging by its code, the project also includes ${what(meta.addedTypes)}: its specific problems were added even though you did not tick ${labels}.`),
      action: `<button type="button" class="chip" id="switch-types" data-types="${meta.types.filter((x) => !meta.addedTypes.includes(x)).join(',')}">${t('Quitar', 'Remove')} ${esc(labels)}</button>`,
    });
  }
  const missing = (meta.profile?.types || [meta.profile?.std]).filter((d) => d && meta.types && !meta.typesAuto && !meta.types.includes(d));
  if (missing.length) {
    const labels = missing.map((d) => TYPE_LABEL[d]).join(and);
    n.push({
      text: t(`Por sus archivos, el proyecto parece incluir ${what(missing)}, pero quitaste ${labels}: no se han buscado sus problemas específicos.`, `Judging by its files, the project seems to include ${what(missing)}, but you unticked ${labels}: its specific problems were not searched for.`),
      action: `<button type="button" class="chip" id="switch-types" data-types="${TYPE_KEYS.filter((x) => meta.types.includes(x) || missing.includes(x)).join(',')}">${t('Incluir', 'Include')} ${esc(labels)}</button>`,
    });
  }
  return n;
}
function notices(meta) {
  const n = noticeList(meta).filter((x) => !x.info);
  return n.length ? `<ul class="notices">${n.map((t) => `<li>${icon('i-info')} <span>${esc(t.text ?? t)}${t.action ? ` ${t.action}` : ''}</span></li>`).join('')}</ul>` : '';
}

const manualCats = () => Object.entries(STANDARDS[std].cats).filter(([, c]) => c.manual).map(([k]) => k);

/** «Qué cubre este análisis»: las cifras en fichas, los tipos de archivo en barras y el detalle al pasar el ratón. */
function scopeHtml(meta) {
  const types = meta.types || [meta.profile?.std || 'web'];
  const manual = manualCats();
  const tile = (label, value, sub, tip, extra = '') => `<div class="scope-tile"${tip ? ` data-tip="${esc(tip)}" tabindex="0"` : ''}><span class="scope-label">${label}</span><b class="scope-value">${value}</b>${sub ? `<span class="scope-sub">${sub}</span>` : ''}${extra}</div>`;
  const pct = meta.totalFiles ? Math.round((meta.scannedFiles / meta.totalFiles) * 100) : 100;
  const files = tile(t('Archivos leídos', 'Files read'), `${num(meta.scannedFiles)}<small> / ${num(meta.totalFiles)}</small>`,
    t(`unas ${num(meta.lines ?? 0)} líneas`, `about ${num(meta.lines ?? 0)} lines`),
    meta.kind !== 'web' && meta.totalFiles > meta.scannedFiles ? t('El resto son imágenes, documentación, archivos minificados o generados y otros sin código, y librerías de terceros, cuyas versiones se revisan aparte.', 'The rest are images, documentation, minified or generated files and other files without code, and third-party libraries, whose versions are checked separately.') : '',
    `<span class="scope-meter" role="img" aria-label="${pct} %"><span style="width:${pct}%"></span></span>`);
  const rules = tile(t('Reglas', 'Rules'), '100+', t('y búsqueda de secretos', 'plus a secrets search'),
    t('Para JavaScript y TypeScript, Python, PHP, Java y Kotlin, Go, Ruby, C#, Swift, Dart, Docker, GitHub Actions, Terraform, AndroidManifest, Info.plist y configuración. Los secretos se buscan por la forma de las claves conocidas (AWS, GitHub, Stripe…) y por valores aleatorios asignados a claves y contraseñas.', 'For JavaScript and TypeScript, Python, PHP, Java and Kotlin, Go, Ruby, C#, Swift, Dart, Docker, GitHub Actions, Terraform, AndroidManifest, Info.plist and configuration. Secrets are found by the shape of well-known keys (AWS, GitHub, Stripe…) and by random-looking values assigned to keys and passwords.'));
  const libs = tile(t('Librerías', 'Libraries'), num(meta.deps || 0), meta.depsSkipped ? t('sin consultar', 'not looked up') : t('comparadas en OSV.dev', 'checked on OSV.dev'),
    meta.depsSkipped ? t('La consulta a OSV.dev está desactivada en «Opciones avanzadas».', 'The OSV.dev lookup is turned off in “Advanced options”.') : t('OSV.dev es la base pública de vulnerabilidades. Cubre npm, PyPI, Packagist, Go, RubyGems, crates.io, Maven y Gradle, NuGet, Pub y Swift.', 'OSV.dev is the public vulnerability database. It covers npm, PyPI, Packagist, Go, RubyGems, crates.io, Maven and Gradle, NuGet, Pub and Swift.'));
  const kind = tile(t('Tipo', 'Type'), esc(typesLabel(types)), esc(STANDARDS[std].title),
    t('Se aplican las reglas comunes a cualquier proyecto y las de este tipo.', 'The rules common to every project apply, plus the ones for this type.')
      + (manual.length ? t(` Las categorías ${manual.join(', ')} no se ven leyendo el código: revísalas a mano.`, ` Categories ${manual.join(', ')} cannot be seen by reading the code: check them by hand.`) : ''));

  // Tipos de archivo: una serie, barras horizontales del color de la marca, con su número al lado
  const langs = Object.entries(meta.langs || {}).sort((x, y) => y[1] - x[1]);
  const top = langs.slice(0, 8);
  const rest = langs.slice(8).reduce((n, [, v]) => n + v, 0);
  if (rest) top.push([t('otros', 'other'), rest]);
  const max = Math.max(1, ...top.map(([, v]) => v));
  const bars = top.length ? `<figure class="scope-bars"><figcaption class="scope-label">${t('Archivos leídos por tipo', 'Files read by type')}</figcaption>
    <ul>${top.map(([k, v]) => `<li data-tip="${esc(k)}: ${v} ${t('archivos', 'files')}"><span class="mono">${esc(k)}</span><span class="scope-track"><span style="width:${(v / max) * 100}%"></span></span><b>${v}</b></li>`).join('')}</ul></figure>` : '';

  const info = noticeList(meta).filter((x) => x.info);
  return `<div class="scope-dash">
    <div class="scope-tiles">${files}${rules}${libs}${kind}</div>
    ${bars}
  </div>
  ${info.length ? `<ul class="scope-notes">${info.map((x) => `<li>${icon('i-info')} <span>${esc(x.text)}</span></li>`).join('')}</ul>` : ''}`;
}

// ───────── Hallazgos ignorados ─────────
function commentFor(file) {
  const base = String(file || '').split('/').pop().toLowerCase();
  if (/\.(html?|xml|plist|vue|svelte|ejs|hbs|twig|md)$/.test(base)) return (t) => `<!-- ${t} -->`;
  if (/\.(py|rb|sh|bash|zsh|ya?ml|toml|tf|tfvars|ini|conf|properties|r|pl|ps1)$|^(dockerfile|containerfile|makefile|procfile|gemfile|\.env.*|\.htaccess|nginx\.conf)$/.test(base)) return (t) => `# ${t}`;
  if (/\.(sql|lua)$/.test(base)) return (t) => `-- ${t}`;
  return (t) => `// ${t}`;
}

function ignoreHelp(g) {
  const dep = isDep(g);
  const entry = dep ? `{ "package": "${g.package.name}", "reason": "…" }`
    : g.file ? `{ "rule": "${g.rule}", "path": "${g.file}", "reason": "…" }` : `{ "rule": "${g.rule}", "reason": "…" }`;
  const inline = !dep && g.file && g.line ? commentFor(g.file)(`reposhield-ignore ${g.rule} -- ${t('motivo', 'reason')}`) : null;
  return `<details class="ignore-how"><summary>${icon('i-flask')} ${dep ? t('¿Es un falso positivo? Cómo ignorar una librería', 'A false positive? How to ignore a library') : t('¿Es un falso positivo? Cómo ignorarlo', 'A false positive? How to ignore it')}</summary>
    ${inline ? `<p>${t('Añade este comentario al final de la línea (o en la línea anterior, con <code>reposhield-ignore-next-line</code>):', 'Add this comment at the end of the line (or on the line before, with <code>reposhield-ignore-next-line</code>):')}</p><pre class="code"><span class="ln">${esc(inline)}</span></pre><p>${t('O bien, para todo el proyecto, en <code>.reposhield.json</code>:', 'Or, for the whole project, in <code>.reposhield.json</code>:')}</p>`
      : `<p>${t('Añádelo a <code>.reposhield.json</code>, en la raíz del repositorio:', 'Add it to <code>.reposhield.json</code>, at the root of the repository:')}</p>`}
    <pre class="code"><span class="ln">{ "ignore": [ ${esc(entry)} ] }</span></pre>
  </details>`;
}

const WHERE_LABEL = { test: t('pruebas', 'tests'), example: t('ejemplos', 'examples'), docs: t('documentación', 'documentation') };
const locLink = (f) => (f.file ? `<span class="mono">${f.url ? `<a href="${esc(f.url)}" target="_blank" rel="noopener noreferrer">${esc(shortPath(f.file))}${f.line ? `:${f.line}` : ''}</a>` : esc(shortPath(f.file))}</span>` : '');

/** Lo encontrado en pruebas, ejemplos y documentación: aparte y sin contar para la nota. */
function asideHtml(list) {
  if (!list.length) return '';
  const shown = list.slice(0, 100);
  const kinds = [...new Set(list.map((f) => WHERE_LABEL[f.where]))].join(', ');
  return `
  <details class="card suppressed-card" id="aside">
    <summary>${icon('i-flask')} ${t('En pruebas, ejemplos y documentación', 'In tests, examples and documentation')} <span class="count-pill">${list.length}</span></summary>
    <p class="muted small">${t(`Es código de ${esc(kinds)}: no llega a producción, así que no cuenta para la nota.`, `This is ${esc(kinds)} code: it does not reach production, so it does not count towards the grade.`)}</p>
    <ul class="sup-list">${shown.map((f) => `
      <li>
        <span class="sev-badge sm sev-${f.sev}">${icon(SEV_ICON[f.sev])}${SEVERITY[f.sev].label}</span>
        <span class="sup-main"><b>${esc(f.title)}</b>
          <small class="muted">${locLink(f)}${f.file ? ' · ' : ''}${esc(WHERE_LABEL[f.where])}</small></span>
      </li>`).join('')}</ul>
    ${list.length > shown.length ? `<p class="muted small">${t(`… y ${list.length - shown.length} más (incluidos en la exportación).`, `… and ${list.length - shown.length} more (included in the export).`)}</p>` : ''}
  </details>`;
}

function suppressedHtml(list, meta) {
  if (!list.length && !meta.configFile) return '';
  const shown = list.slice(0, 100);
  return `
  <details class="card suppressed-card" id="suppressed">
    <summary>${icon('i-circle-minus')} ${t('Hallazgos ignorados', 'Ignored findings')} <span class="count-pill">${list.length}</span></summary>
    <p class="muted small">${t('Marcados a propósito con comentarios', 'Deliberately marked with')} <code>reposhield-ignore</code>${t('', ' comments')}${meta.configFile ? ` ${t('o en', 'or in')} <code>${esc(meta.configFile)}</code>` : ''}. ${t('No cuentan en la puntuación. Revísalos de vez en cuando: un motivo que era cierto puede dejar de serlo.', 'They do not count towards the score. Review them now and then: a reason that was true may stop being so.')}</p>
    ${list.length ? `<ul class="sup-list">${shown.map((f) => `
      <li>
        <span class="sev-badge sm sev-${f.sev}">${icon(SEV_ICON[f.sev])}${SEVERITY[f.sev].label}</span>
        <span class="sup-main"><b>${esc(f.title)}</b>
          <small class="muted">${f.file ? `<span class="mono">${f.url ? `<a href="${esc(f.url)}" target="_blank" rel="noopener noreferrer">${esc(shortPath(f.file))}${f.line ? `:${f.line}` : ''}</a>` : esc(shortPath(f.file))}</span> · ` : ''}${f.suppressed.by === 'inline' ? t('comentario en el código', 'comment in the code') : esc(f.suppressed.where)}</small>
          ${f.suppressed.reason ? `<span class="sup-reason">“${esc(f.suppressed.reason)}”</span>` : `<span class="sup-reason muted">${t('Sin motivo indicado', 'No reason given')}</span>`}</span>
      </li>`).join('')}</ul>` : `<p class="muted">${t('El archivo de configuración no ha ignorado ningún hallazgo en este análisis.', 'The configuration file did not ignore any finding in this scan.')}</p>`}
    ${list.length > shown.length ? `<p class="muted small">${t(`… y ${list.length - shown.length} más (incluidos en la exportación).`, `… and ${list.length - shown.length} more (included in the export).`)}</p>` : ''}
  </details>`;
}

function filtered() {
  return report.findings.filter((f) =>
    filters.sev.has(f.sev) && (!filters.cat || f.std[std] === filters.cat) &&
    (!filters.q || `${f.title} ${f.file || ''} ${whatOf(f)}`.toLowerCase().includes(filters.q)));
}

function groupFindings(list) {
  const groups = new Map();
  for (const f of list) {
    // Lo que aún no está en ningún commit va aparte: sus pasos son otros (f.uncommitted, js/worker.js)
    const key = f.rule === 'dep-vulnerable' ? `dep:${f.package.ecosystem}:${f.package.name}:${f.package.version}` : `${f.rule}|${f.sev}|${f.uncommitted ? 'u' : ''}`;
    if (!groups.has(key)) groups.set(key, { ...f, items: [] });
    groups.get(key).items.push(f);
  }
  return [...groups.values()];
}

const isDep = (f) => f.rule === 'dep-vulnerable';

function renderFindings() {
  const list = filtered();
  const code = list.filter((f) => !isDep(f));
  const deps = list.filter(isDep);
  const groups = groupFindings(code);
  $('#f-count').textContent = list.length === report.findings.length
    ? t(`${groups.length} tipo(s) de problema en el código (${code.length} apariciones) · ${deps.length} librería(s) vulnerables`, `${groups.length} kind(s) of problem in the code (${code.length} occurrences) · ${deps.length} vulnerable librar${deps.length === 1 ? 'y' : 'ies'}`)
    : t(`Mostrando ${list.length} de ${report.findings.length} hallazgos`, `Showing ${list.length} of ${report.findings.length} findings`);

  if (!report.findings.length) {
    // reposhield-ignore-next-line xss-innerhtml -- plantilla propia: todo lo que viene del repo o de OSV pasa por esc()
    $('#findings').innerHTML = `<div class="empty-state">${icon('i-shield-check', 'ico big ok')}<h3>${t('¡No se ha encontrado ningún problema!', 'No problems found!')}</h3><p>${t('Sigue manteniendo tus dependencias al día y revisa de nuevo tras cambios importantes.', 'Keep your dependencies up to date and check again after major changes.')}</p></div>`;
    return;
  }
  if (!list.length) {
    // reposhield-ignore-next-line xss-innerhtml -- plantilla propia: todo lo que viene del repo o de OSV pasa por esc()
    $('#findings').innerHTML = `<div class="empty-state">${icon('i-search', 'ico big')}<h3>${t('No hay resultados con estos filtros', 'No results with these filters')}</h3></div>`;
    return;
  }

  let html = '';
  if (groups.length) {
    html += `<h3 class="block-title">${icon('i-file')} ${t('En tu código y configuración', 'In your code and configuration')}</h3>`;
    let lastSev = null;
    for (const g of groups) {
      if (g.sev !== lastSev) {
        lastSev = g.sev;
        html += `<h4 class="sev-heading sev-${g.sev}">${icon(SEV_ICON[g.sev])} ${t(`Gravedad ${SEVERITY[g.sev].label.toLowerCase()}`, `${SEVERITY[g.sev].label} severity`)} <small>${SEVERITY[g.sev].plain}</small></h4>`;
      }
      html += groupCard(g);
    }
  }
  if (deps.length) html += depsBlock(deps);
  // reposhield-ignore-next-line xss-innerhtml -- plantilla propia: todo lo que viene del repo o de OSV pasa por esc()
  $('#findings').innerHTML = html;
  $('#deps-more')?.addEventListener('click', (e) => {
    $$('#deps-table tr.extra').forEach((tr) => { tr.hidden = false; });
    e.target.remove();
  });
}

function depsBlock(deps) {
  const sorted = [...deps].sort((a, b) => SEVERITY[a.sev].order - SEVERITY[b.sev].order || (b.package.direct === true) - (a.package.direct === true) || a.package.name.localeCompare(b.package.name));
  const direct = sorted.filter((d) => d.package.direct === true).length;
  const eco = new Set(sorted.map((d) => d.package.ecosystem));
  const cmd = eco.has('npm') ? '<code>npm audit fix</code>' : eco.has('PyPI') ? `<code>pip install -U &lt;${t('paquete', 'package')}&gt;</code>` : t('el gestor de paquetes de tu proyecto', "your project's package manager");
  const LIMIT = 25;
  const code = sorted[0].std[std];
  const cat = catsOf()[code];
  const depsTable = `
    <div class="table-wrap">
      <table id="deps-table" class="deps-table">
        <thead><tr><th scope="col">${t('Gravedad', 'Severity')}</th><th scope="col">${t('Librería', 'Library')}</th><th scope="col">${t('Versión', 'Version')}</th><th scope="col">${t('Tipo', 'Type')}</th><th scope="col">${t('Fallos publicados', 'Published flaws')}</th><th scope="col">${t('Actualizar a', 'Update to')}</th></tr></thead>
        <tbody>${sorted.map((d, i) => {
          const p = d.package;
          const fix = d.advisories.map((a) => a.fixed).filter(Boolean).sort(cmpV).pop();
          return `<tr${i >= LIMIT ? ' class="extra" hidden' : ''}>
            <td><span class="sev-badge sm sev-${d.sev}">${icon(SEV_ICON[d.sev])}${SEVERITY[d.sev].label}</span></td>
            <td><b class="mono">${esc(p.name)}</b><br><small class="muted">${esc(ecosystemLabel(p.ecosystem))}</small></td>
            <td class="mono">${esc(p.version)}</td>
            <td>${p.direct === true ? `<span class="tag tag-direct">${t('Directa', 'Direct')}</span>` : p.direct === false ? `<span class="tag">${t('Indirecta', 'Indirect')}</span>` : '<span class="muted">—</span>'}</td>
            <td><details class="adv"><summary>${t(`${d.advisories.length} fallo(s)`, `${d.advisories.length} flaw(s)`)}</summary><ul>${d.advisories.map((a) => `
              <li><span class="sev-badge sm sev-${a.severity}">${SEVERITY[a.severity].label}</span> <a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.aliases[0] || a.id)}</a> ${esc(a.summary)}</li>`).join('')}</ul></details></td>
            <td>${fix ? `<b class="fixed-in mono">${esc(fix)}</b>` : `<span class="muted">${t('Sin versión corregida', 'No fixed version')}</span>`}</td>
          </tr>`;
        }).join('')}</tbody>
      </table>
    </div>
    ${sorted.length > LIMIT ? `<button id="deps-more" class="btn btn-ghost">${t(`Mostrar las ${sorted.length - LIMIT} restantes`, `Show the remaining ${sorted.length - LIMIT}`)}</button>` : ''}`;
  return `
  <h3 class="block-title" id="deps-title">${icon('i-package')} ${t('En las librerías que usas', 'In the libraries you use')} <small>(${sorted.length})</small></h3>
  <div class="card deps-card">
    ${essentialsHtml({ rule: 'dep-vulnerable' }, cat, code, t(`Tu proyecto usa ${sorted.length} versión(es) de librerías con fallos de seguridad publicados. ${direct ? `<b>${direct}</b> las has instalado tú directamente; el resto son <b>indirectas</b> (las traen otras librerías).` : ''}`, `Your project uses ${sorted.length} library version(s) with published security flaws. ${direct ? `<b>${direct}</b> you installed directly; the rest are <b>indirect</b> (other libraries bring them in).` : ''}`), depsTable)}
    <div class="fix"><h4>${icon('i-bulb')} ${t('Cómo solucionarlo', 'How to fix it')}</h4><ol>${t(`
      <li>Empieza por las <b>críticas</b> y <b>altas</b>, y por las librerías <b>directas</b>: actualízalas a la versión indicada en "Actualizar a".</li>
      <li>Prueba la corrección automática: ${cmd}. Muchas indirectas se arreglan solas al actualizar las directas.</li>
      <li>Activa Dependabot o Renovate para recibir estas actualizaciones automáticamente.</li>
      <li>Ejecuta tus pruebas después de actualizar por si hay cambios incompatibles.</li>`, `
      <li>Start with the <b>critical</b> and <b>high</b> ones, and with the <b>direct</b> libraries: update them to the version shown under “Update to”.</li>
      <li>Try the automatic fix: ${cmd}. Many indirect ones fix themselves when you update the direct ones.</li>
      <li>Turn on Dependabot or Renovate to get these updates automatically.</li>
      <li>Run your tests after updating in case there are breaking changes.</li>`)}
    </ol></div>
    ${moreHtml({ rule: 'dep-vulnerable' }, cat, code, null)}
    ${ignoreHelp(sorted[0])}
  </div>`;
}

function cmpV(a, b) {
  const pa = String(a).split(/[.-]/).map((x) => parseInt(x, 10) || 0), pb = String(b).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  return 0;
}

function groupCard(g) {
  const code = g.std[std];
  const cat = catsOf()[code];
  const n = g.items.length;
  const first = g.items[0];
  const where = first.file ? `${shortPath(first.file)}${first.line ? `:${first.line}` : ''}${n > 1 ? t(` y ${n - 1} más`, ` and ${n - 1} more`) : ''}` : t('Todo el proyecto', 'Whole project');
  return `
  <details class="group sev-${g.sev}">
    <summary>
      <span class="sev-badge sev-${g.sev}">${icon(SEV_ICON[g.sev])}${SEVERITY[g.sev].label}</span>
      <span class="g-main">
        <span class="g-title">${esc(g.title)}</span>
        <span class="g-meta">${icon(cat.icon)} ${catLabel(code)}${esc(cat.name)} <span class="dot">•</span> ${icon('i-file')} <span class="mono">${esc(where)}</span>
          ${g.conf === 'low' ? `<span class="tag">${t('Revisar a mano', 'Review by hand')}</span>` : ''}
          ${g.items.every((i) => i.test) ? `<span class="tag">${t('Código de pruebas', 'Test code')}</span>` : ''}
          ${g.uncommitted ? `<span class="tag">${t('Sin commit todavía', 'Not committed yet')}</span>` : ''}</span>
        ${termFor(g) ? `<span class="g-term">${esc(termFor(g))}</span>` : ''}
      </span>
      ${n > 1 ? `<span class="count-pill" title="${t('Apariciones', 'Occurrences')}">${n}×</span>` : ''}
      ${icon('i-chevron', 'ico chev')}
    </summary>
    <div class="g-body">
      ${uncommittedHtml(g)}
      ${firstStepHtml(g.fix)}
      ${essentialsHtml(g, cat, code, esc(whatOf(g)), g.items.some((i) => i.file) ? locationsHtml(g.items) : '')}
      ${g.advisories ? advisoriesHtml(g.advisories) : ''}
      <div class="fix">
        <h4>${icon('i-bulb')} ${t('Cómo solucionarlo', 'How to fix it')}</h4>
        <ol>${g.fix.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
      </div>
      ${checkHtml(g)}
      ${moreHtml(g, cat, code, explainFor(g.items.find((i) => i.file) || g)?.code)}
      ${ignoreHelp(g)}
    </div>
  </details>`;
}

// ───────── Explicación (js/explain.js) ─────────
// A la vista, lo esencial y en este orden: qué es, dónde está en tu código, qué podría pasar y cómo
// arreglarlo. Plegado, en «Saber más»: el ataque contado paso a paso, un ejemplo y referencias.

/** Carpeta local: el archivo aún no está en ningún commit, así que todavía se está a tiempo. */
const UNCOMMITTED_NOTE = t('Este archivo aún no está en ningún commit: si se corrige antes de hacer commit, no llegará al historial de Git ni a GitHub.', 'This file is not in any commit yet: if it is fixed before committing, it will never reach the Git history or GitHub.');
function uncommittedHtml(g) {
  return g.uncommitted ? `<p class="first-step">${icon('i-shield-check')} <span><b>${t('Aún hay tiempo.', 'There is still time.')}</b> ${esc(UNCOMMITTED_NOTE)}</span></p>` : '';
}

/** «Lo primero»: el primer paso del arreglo, para quien solo lea una línea. */
function firstStepHtml(fix) {
  return fix?.length > 1 ? `<p class="first-step">${icon('i-zap')} <span><b>${t('Lo primero:', 'First step:')}</b> ${esc(fix[0])}</span></p>` : '';
}

/** Qué hemos encontrado · (dónde está) · qué podría pasar. */
function essentialsHtml(g, cat, code, what, where = '') {
  const e = explainFor(g);
  return `<div class="ex-block"><h4>${icon('i-info')} ${t('¿Qué hemos encontrado?', 'What did we find?')}</h4><p>${what}</p></div>
    ${where}
    <div class="ex-block">${e
      ? `<h4>${icon('i-alert')} ${t('¿Qué podría pasar?', 'What could happen?')}</h4><p>${esc(e.impact)}</p>`
      : `<h4>${icon(cat.icon)} ${t('¿Por qué importa?', 'Why does it matter?')} <small>(${catLabel(code)}${esc(cat.name)})</small></h4><p>${esc(cat.plain)}</p>`}</div>`;
}

/** Detecciones orientativas: cómo saber si el aviso es real. */
function checkHtml(g) {
  if (g.conf !== 'low') return '';
  return `<div class="check">
      <h4>${icon('i-flask')} ${t('¿Es un aviso real? Cómo comprobarlo', 'Is it a real issue? How to check')}</h4>
      <p>${esc(CHECK[g.rule] || t('Esta detección es orientativa: puede ser un falso positivo. Compruébala antes de cambiar nada.', 'This detection is a hint: it may be a false positive. Check it before changing anything.'))}</p>
    </div>`;
}

/** Lo que amplía la explicación, plegado. */
function moreHtml(g, cat, code, example) {
  const e = explainFor(g);
  return `<details class="more">
      <summary>${icon('i-book')} ${t('Saber más', 'Learn more')} <small>${example ? t('cómo lo aprovecharía un atacante, un ejemplo de código y referencias', 'how an attacker would exploit it, a code example and references') : t('cómo lo aprovecharía un atacante y referencias', 'how an attacker would exploit it and references')}</small></summary>
      ${attackHtml(e)}
      ${codeCompareHtml(example)}
      ${refsHtml(e?.refs, cat, code)}
    </details>`;
}

/** El ataque contado en sencillo y, plegado (o desplegado en papel), el detalle técnico. */
function attackHtml(e, print = false) {
  if (!e?.attack) return '';
  const tech = print
    ? `<p class="attack-tech"><b>${t('Detalles técnicos', 'Technical details')}:</b> ${esc(e.attack)}</p>`
    : `<details class="attack-tech"><summary>${t('Detalles técnicos', 'Technical details')}</summary><p>${esc(e.attack)}</p></details>`;
  return `<div class="attack${print ? ' pr-keep' : ''}"><h4>${icon('i-user')} ${t('¿Cómo lo aprovecharía un atacante?', 'How would an attacker exploit it?')}</h4>
      ${e.plain ? `<p>${esc(e.plain)}</p>${tech}` : `<p>${esc(e.attack)}</p>`}</div>`;
}

function codeCompareHtml(c) {
  if (!c) return '';
  return `<div class="code-compare">
      <h4>${icon('i-file')} ${t('Ejemplo: antes y después', 'Example: before and after')} <small>(${esc(LANG_LABEL[c.lang] || c.lang)})</small></h4>
      <div class="cc-grid">
        <figure class="cc cc-bad"><figcaption>${icon('i-x')} ${t('Inseguro', 'Insecure')}</figcaption><pre><code>${esc(c.bad)}</code></pre></figure>
        <figure class="cc cc-good"><figcaption>${icon('i-check')} ${t('Seguro', 'Secure')}</figcaption><pre><code>${esc(c.good)}</code></pre></figure>
      </div>
    </div>`;
}

function refsHtml(refs = [], cat, code) {
  return `<div class="refs">
      <h4>${icon('i-book')} ${t('Para saber más', 'Further reading')}</h4>
      <ul>
        <li><b>${catLabel(code)}${esc(cat.name)}</b> (${esc(STANDARDS[std].title)}): ${esc(cat.plain)}</li>
        ${refs.map((r) => `<li><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.label)} ${icon('i-external')}</a></li>`).join('')}
      </ul>
    </div>`;
}

function advisoriesHtml(advs) {
  return `<div class="advisories"><h4>${icon('i-package')} ${t('Vulnerabilidades publicadas', 'Published vulnerabilities')}</h4><ul>${advs.map((a) => `
    <li><span class="sev-badge sm sev-${a.severity}">${icon(SEV_ICON[a.severity])}${SEVERITY[a.severity].label}</span>
      <a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.aliases[0] || a.id)}</a>
      <span>${esc(a.summary)}</span>
      ${a.fixed ? `<small class="fixed-in">${t('Corregido en', 'Fixed in')} ${esc(a.fixed)}</small>` : ''}</li>`).join('')}</ul></div>`;
}

function locationsHtml(items) {
  const shown = items.slice(0, 12);
  // Con fragmento de código, cada sitio es un desplegable que lo enseña; sin él (p. ej. un archivo binario), una línea
  const tag = (f) => (f.snippet ? ['details', 'summary'] : ['div', 'div']);
  return `<div class="locations"><h4>${icon('i-file')} ${t('Dónde está', 'Where it is')}</h4>${shown.map((f) => `
    <${tag(f)[0]} class="loc">
      <${tag(f)[1]} class="loc-head">
        <span class="mono">${esc(f.file)}${f.line ? `<b>:${f.line}</b>` : ''}</span>
        ${f.extra ? `<small class="muted">${t(`(+${f.extra} más en este archivo)`, `(+${f.extra} more in this file)`)}</small>` : ''}
        ${f.url ? `<a href="${esc(f.url)}" target="_blank" rel="noopener noreferrer" class="loc-link">${t('Ver', 'View')} ${icon('i-external')}</a>` : ''}
      </${tag(f)[1]}>
      ${f.snippet ? `<pre class="code" aria-label="${t('Fragmento de código', 'Code snippet')}">${f.snippet.map((l) => `<span class="ln${l.hit ? ' hit' : ''}"><i>${l.n}</i>${esc(l.text) || ' '}</span>`).join('')}</pre>` : ''}
    </${tag(f)[0]}>`).join('')}
    ${items.length > shown.length ? `<p class="muted">${t(`… y ${items.length - shown.length} apariciones más (incluidas en la exportación).`, `… and ${items.length - shown.length} more occurrences (included in the export).`)}</p>` : ''}</div>`;
}

const shortPath = (p) => (p.length > 48 ? '…' + p.slice(-46) : p);

// ───────── Exportación ─────────
function download(name, text, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const fileBase = () => `reposhield-${report.meta.target.replace(/[^\w.-]+/g, '_')}-${report.meta.scannedAt.slice(0, 10)}`;

// schemaVersion: sube cuando cambie el formato del informe de forma que otra herramienta lo note (ver README)
const REPORT_SCHEMA = 1;
function exportJSON() { download(`${fileBase()}.json`, JSON.stringify({ schemaVersion: REPORT_SCHEMA, generator: 'RepoShield', ...report }, null, 2), 'application/json'); }
function exportSARIF() { download(`${fileBase()}.sarif`, JSON.stringify(toSarif(report), null, 2), 'application/sarif+json'); }

/** Mermaid: lo dibujan GitHub, GitLab y la mayoría de editores. Las etiquetas van entre comillas y sin comillas dentro. */
const mmd = (x) => String(x).replace(/"/g, "'").replace(/[\n\r]+/g, ' ');
const snippetMd = (f) => ['```', ...f.snippet.map((l) => `${l.hit ? '>' : ' '} ${String(l.n).padStart(4)} | ${l.text}`), '```'];

async function exportMarkdown() {
  const { meta, summary } = report;
  const lines = [
    `# ${t('Informe de seguridad', 'Security report')} — ${meta.target}`, '',
    `- ${t('Fecha', 'Date')}: ${new Date(meta.scannedAt).toLocaleString(lang)}`,
    meta.path ? `- ${t('Carpeta', 'Folder')}: \`${meta.path}\`` : '',
    meta.sha ? `- Commit: \`${meta.sha}\` (${meta.kind === 'local' ? t(`rama ${meta.branch}, último commit; se analizan los archivos tal como están en la carpeta`, `branch ${meta.branch}, latest commit; the files are scanned as they are in the folder`) : t(`rama ${meta.branch}`, `branch ${meta.branch}`)})` : '',
    `- ${t('Puntuación', 'Score')}: **${summary.score}/100 (${t('nota', 'grade')} ${summary.grade})** — ${VERDICT[summary.verdict].title}`,
    `- ${t('Tipo de proyecto', 'Project type')}: ${typesLabel(meta.types || [meta.profile?.std || 'web'])}`,
    `- ${t('Hallazgos', 'Findings')}: ${SEV_KEYS.map((k) => `${SEVERITY[k].label} ${summary.bySev[k]}`).join(' · ')}`,
    report.suppressed.length ? `- ${t('Ignorados a propósito', 'Deliberately ignored')}: ${report.suppressed.length} (${t('no cuentan en la puntuación', 'not counted in the score')})` : '',
    report.aside.length ? `- ${t('En pruebas, ejemplos y documentación', 'In tests, examples and documentation')}: ${report.aside.length} (${t('no cuentan en la puntuación', 'not counted in the score')})` : '', '',
  ];
  if (siteNote(meta)) lines.push(`> ${siteNote(meta)}`, '');
  if (meta.site) {
    const via = { pages: t('está en GitHub Pages', 'is on GitHub Pages'), homepage: t('enlaza al repositorio, que la indica como su web', 'links to the repository, which lists it as its website'), link: t('enlaza a un solo repositorio (sin confirmar)', 'links to a single repository (unconfirmed)') }[meta.site.via];
    lines.push('```mermaid', 'flowchart LR',
      `  web["${mmd(new URL(meta.site.url).host)}"] -- "${mmd(via)}" --> repo["${mmd(meta.target)}"]`,
      `  web --> c1["${mmd(meta.site.read ? t('Web publicada: HTTPS, CSP, librerías del CDN', 'Published site: HTTPS, CSP, CDN libraries') : t('Web publicada: no se pudo leer', 'Published site: could not be read'))}"]`,
      `  repo --> c2["${mmd(t(`Código: ${meta.scannedFiles} archivos`, `Code: ${meta.scannedFiles} files`))}"]`, '```', '');
  }
  const present = SEV_KEYS.filter((k) => summary.bySev[k]);
  if (present.length) lines.push('```mermaid', `pie showData title ${mmd(t('Hallazgos por gravedad', 'Findings by severity'))}`, ...present.map((k) => `  "${mmd(SEVERITY[k].label)}" : ${summary.bySev[k]}`), '```', '');
  {
    const st = stepsOf(report.findings);
    const item = (g) => `- **${g.title}** (${SEVERITY[g.sev].label})${g.items.length > 1 ? ` (${g.items.length}×)` : ''}${g.fix?.[0] ? ` — ${g.fix[0]}` : ''}`;
    lines.push(`## ${t('Qué hacer ahora', 'What to do now')}`, '');
    if (!report.findings.length) lines.push(t('No hay nada que corregir. Vuelve a analizar cuando cambies el código o añadas librerías.', 'There is nothing to fix. Scan again when you change the code or add libraries.'), '');
    else {
      let n = 0;
      if (st.now.length) lines.push(`${++n}. **${STEP_TITLE.now()}**`, '', ...st.now.map((g) => `   ${item(g)}`), '');
      if (st.soon.length) lines.push(`${++n}. **${STEP_TITLE.soon()}**`, '', ...st.soon.map((g) => `   ${item(g)}`), '');
      if (st.later.length) lines.push(`${++n}. **${STEP_TITLE.later()}**: ${laterText(st.later.length)}`, '');
      if (st.doubt) lines.push(stepsOutro(st.doubt), '');
    }
  }
  {
    const S = STANDARDS[std], by = summary.byStd[std];
    lines.push(`### ${S.title}`, '', t('| Categoría | Crít. | Alta | Media | Baja | Info |', '| Category | Crit. | High | Medium | Low | Info |'), '|---|---|---|---|---|---|',
      ...Object.entries(S.cats).filter(([c]) => c !== 'OTRO' || by.OTRO).map(([c, o]) => `| ${catLabel(c)}${o.name} | ${SEV_KEYS.map((x) => by[c]?.[x] || 0).join(' | ')} |`), '');
  }
  const depList = report.findings.filter(isDep);
  if (depList.length) {
    lines.push(`## ${t('Librerías con vulnerabilidades conocidas', 'Libraries with known vulnerabilities')} (${depList.length})`, '', t('| Gravedad | Librería | Versión | Tipo | Fallos | Actualizar a |', '| Severity | Library | Version | Type | Flaws | Update to |'), '|---|---|---|---|---|---|',
      ...depList.map((d) => `| ${SEVERITY[d.sev].label} | ${d.package.name} (${ecosystemLabel(d.package.ecosystem)}) | ${d.package.version} | ${d.package.direct === true ? t('Directa', 'Direct') : d.package.direct === false ? t('Indirecta', 'Indirect') : '—'} | ${d.advisories.map((a) => `[${a.aliases[0] || a.id}](${a.url})`).join(', ')} | ${d.advisories.map((a) => a.fixed).filter(Boolean).sort(cmpV).pop() || '—'} |`), '');
  }
  for (const g of groupFindings(report.findings.filter((f) => !isDep(f)))) {
    lines.push(`## [${SEVERITY[g.sev].label}] ${g.title}`, '', `*${catLabel(g.std[std])}${STANDARDS[std].cats[g.std[std]].name}*${termFor(g) ? ` · ${termFor(g)}` : ''}${g.conf === 'low' ? t(' — revisar a mano', ' — review by hand') : ''}`, '', whatOf(g), '');
    if (g.advisories) lines.push(...g.advisories.map((a) => `- [${a.aliases[0] || a.id}](${a.url}) (${SEVERITY[a.severity].label}) ${a.summary}${a.fixed ? ` — ${t('corregido en', 'fixed in')} ${a.fixed}` : ''}`), '');
    const e = explainFor(g);
    if (e) {
      lines.push(`**${t('Qué podría pasar', 'What could happen')}:** ` + e.impact, '', `**${t('Cómo lo aprovecharía un atacante', 'How an attacker would exploit it')}:** ` + (e.plain || e.attack), '');
      if (e.plain) lines.push(`*${t('Detalles técnicos', 'Technical details')}:* ` + e.attack, '');
      const c = explainFor(g.items.find((i) => i.file) || g)?.code;
      if (c) lines.push(`**${t('Ejemplo', 'Example')} (${LANG_LABEL[c.lang] || c.lang}):**`, '', `${t('Inseguro', 'Insecure')}:`, '', '```', c.bad, '```', '', `${t('Seguro', 'Secure')}:`, '', '```', c.good, '```', '');
    }
    if (g.uncommitted) lines.push(`**${t('Aún hay tiempo', 'There is still time')}:** ${UNCOMMITTED_NOTE}`, '');
    lines.push(`**${t('Cómo solucionarlo', 'How to fix it')}:**`, '', ...g.fix.map((s, i) => `${i + 1}. ${s}`), '');
    if (e?.refs.length) lines.push(`**${t('Para saber más', 'Further reading')}:** ` + e.refs.map((r) => `[${r.label}](${r.url})`).join(' · '), '');
    const locs = g.items.filter((f) => f.file);
    if (locs.length) lines.push(`**${t('Dónde', 'Where')}:**`, '', ...locs.map((f) => `- ${f.url ? `[${f.file}${f.line ? `:${f.line}` : ''}](${f.url})` : f.file}`), '');
    // Tu código, con los secretos ya enmascarados por el analizador (snippetOf en scanner.js); como mucho 3
    for (const f of locs.filter((x) => x.snippet).slice(0, 3)) lines.push(`\`${f.file}:${f.line}\``, '', ...snippetMd(f), '');
  }
  if (report.aside.length) {
    lines.push(`## ${t('En pruebas, ejemplos y documentación', 'In tests, examples and documentation')} (${report.aside.length})`, '', t('No cuentan en la puntuación: es código que no llega a producción.', 'Not counted in the score: this code does not reach production.'), '', t('| Gravedad | Hallazgo | Dónde | Tipo |', '| Severity | Finding | Where | Type |'), '|---|---|---|---|',
      ...report.aside.map((f) => `| ${SEVERITY[f.sev].label} | ${f.title.replace(/\|/g, '\\|')} | ${f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : t('proyecto', 'project')} | ${WHERE_LABEL[f.where]} |`), '');
  }
  if (report.suppressed.length) {
    lines.push(`## ${t('Hallazgos ignorados', 'Ignored findings')} (${report.suppressed.length})`, '', t('| Gravedad | Hallazgo | Dónde | Ignorado en | Motivo |', '| Severity | Finding | Where | Ignored in | Reason |'), '|---|---|---|---|---|',
      ...report.suppressed.map((f) => `| ${SEVERITY[f.sev].label} | ${f.title.replace(/\|/g, '\\|')} | ${f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : t('proyecto', 'project')} | ${f.suppressed.by === 'inline' ? t('comentario', 'comment') : f.suppressed.where} | ${(f.suppressed.reason || '—').replace(/\|/g, '\\|')} |`), '');
  }
  if (report.findings.length) {
    lines.push(`## ${t('Arréglalo con tu IA', 'Fix it with your AI')}`, '', t('Pega este prompt en el asistente de IA de tu editor, con el proyecto abierto:', 'Paste this prompt into your editor’s AI assistant, with the project open:'), '', '````text', fixPrompt(await checkerInfo()), '````', '');
  }
  download(`${fileBase()}.md`, lines.filter((l) => l !== null).join('\n').replace(/\n{3,}/g, '\n\n'), 'text/markdown');
}

// ───────── Impresión / PDF ─────────
// Documento propio para papel: portada con la nota, tabla resumen numerada, detalle
// compacto, librerías, ignorados y un anexo que explica cada categoría OWASP una sola vez.
const PRINT_LOCS = 16;

/** «Saber más» en el PDF: ataque, ejemplo de código y referencias, después de lo esencial. */
function prMore(g) {
  const e = explainFor(g);
  const c = explainFor(g.items?.find((i) => i.file) || g)?.code;
  if (!e?.attack && !c && !e?.refs?.length) return '';
  // Mismos bloques que la tarjeta de la web, desplegados (en papel no se puede abrir nada)
  return `<div class="more pr-more">
      <p class="pr-more-t">${icon('i-book')} ${t('Saber más', 'Learn more')}</p>
      ${attackHtml(e, true)}
      ${c ? `<div class="pr-keep">${codeCompareHtml(c)}</div>` : ''}
      ${prRefs(e?.refs)}
    </div>`;
}
// En papel los enlaces no se pueden pulsar: se escribe la dirección
const prRefs = (refs) => (refs?.length ? `<div class="refs pr-keep"><h4>${icon('i-book')} ${t('Para saber más', 'Further reading')}</h4><ul>${refs.map((r) => `<li>${esc(r.label)} <span class="m">${esc(r.url)}</span></li>`).join('')}</ul></div>` : '');

function printDoc() {
  ensureStd(report);
  const { meta, summary } = report;
  const S = STANDARDS[std];
  const v = VERDICT[summary.verdict];
  const code = groupFindings(report.findings.filter((f) => !isDep(f)));
  const deps = report.findings.filter(isDep).sort((a, b) => SEVERITY[a.sev].order - SEVERITY[b.sev].order || a.package.name.localeCompare(b.package.name));
  const badge = (sev) => `<span class="sev-badge sm sev-${sev}">${icon(SEV_ICON[sev])}${SEVERITY[sev].label}</span>`;
  const catName = (c) => (c === 'OTRO' ? S.cats[c].name : `${c} · ${S.cats[c].name}`);
  const loc = (f) => (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : t('Todo el proyecto', 'Whole project'));
  const notes = [];
  if (siteNote(meta)) notes.push(siteNote(meta));
  if (meta.limited) notes.push(t('Análisis limitado de una web publicada: solo se revisa el HTML visible.', 'Limited scan of a published website: only the visible HTML is checked.'));
  if (meta.truncated) notes.push(t('Repositorio muy grande: GitHub no devolvió la lista completa de archivos; el análisis es parcial.', 'Very large repository: GitHub did not return the full file list; the scan is partial.'));
  if (meta.cappedFiles) notes.push(cappedNote(meta));
  if (meta.bigCount) notes.push(bigNote(meta));
  if (meta.failedFiles) notes.push(t(`${meta.failedFiles} archivos no se pudieron descargar.`, `${meta.failedFiles} files could not be downloaded.`));
  if (meta.depsError) notes.push(meta.depsError);
  if (meta.configError) notes.push(meta.configError);

  const head = `
  <div class="pr-brand"><svg class="brand-mark" viewBox="0 0 24 24" aria-hidden="true"><use href="#i-shield-check"/></svg><span>RepoShield</span></div>
  <p class="eyebrow">${t('Informe de seguridad', 'Security report')} · ${new Date(meta.scannedAt).toLocaleString(lang)}</p>
  <div class="pr-head">
    <div>
      <h1>${esc(meta.target)}</h1>
      ${meta.description ? `<p class="mut">${esc(meta.description)}</p>` : ''}
      <dl class="pr-meta">
        ${meta.sha ? `<dt>${t('Rama · commit', 'Branch · commit')}</dt><dd>${esc(meta.branch)} · <code>${esc(meta.sha.slice(0, 12))}</code></dd>` : ''}
        <dt>${t('Origen', 'Source')}</dt><dd><code>${esc(meta.url || meta.path)}</code></dd>
        <dt>${t('Alcance', 'Scope')}</dt><dd>${t(`${meta.scannedFiles} de ${meta.totalFiles} archivos · ${meta.deps || 0} librerías ${meta.depsSkipped ? 'sin consultar' : 'revisadas'}`, `${meta.scannedFiles} of ${meta.totalFiles} files · ${meta.deps || 0} libraries ${meta.depsSkipped ? 'not looked up' : 'checked'}`)}</dd>
        <dt>${t('Tipo de proyecto', 'Project type')}</dt><dd>${esc(typesLabel(meta.types || [meta.profile?.std || 'web']))}</dd>
        <dt>${t('Clasificación', 'Classification')}</dt><dd>${esc(S.title)}</dd>
      </dl>
    </div>
    <div class="card verdict verdict-${summary.verdict} pr-score">
      ${gauge(summary.score, summary.grade, summary.verdict)}
      <h2>${icon(v.icon)} ${v.title}</h2>
    </div>
  </div>
  <p class="pr-verdict">${esc(v.text(summary))}</p>
  <div class="pr-sev">${SEV_KEYS.map((k) => `<div class="sev-${k}"><span>${icon(SEV_ICON[k])}${SEVERITY[k].label}</span><b>${summary.bySev[k]}</b></div>`).join('')}</div>
  ${report.suppressed.length ? `<p class="mut" style="margin-top:6pt;font-size:8pt">${t(`${report.suppressed.length} hallazgo(s) ignorado(s) a propósito, que no cuentan en la puntuación (ver el apartado final).`, `${report.suppressed.length} finding(s) deliberately ignored, not counted in the score (see the final section).`)}</p>` : ''}
  ${report.aside.length ? `<p class="mut" style="margin-top:6pt;font-size:8pt">${t(`${report.aside.length} hallazgo(s) en pruebas, ejemplos y documentación, que no cuentan en la puntuación (ver el apartado final).`, `${report.aside.length} finding(s) in tests, examples and documentation, not counted in the score (see the final section).`)}</p>` : ''}
  ${notes.length ? `<ul class="pr-notes">${notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}`;

  // Tabla resumen: un problema por fila (código agrupado por regla; cada librería aparte)
  const rows = [
    ...code.map((g, i) => ({ id: `P${i + 1}`, sev: g.sev, title: g.title, cat: g.std[std], where: g.items[0].file ? `${loc(g.items[0])}${g.items.length > 1 ? t(` y ${g.items.length - 1} más`, ` and ${g.items.length - 1} more`) : ''}` : t('Todo el proyecto', 'Whole project') })),
    ...deps.map((d, i) => ({ id: `L${i + 1}`, sev: d.sev, title: `${d.package.name} ${d.package.version} (${ecosystemLabel(d.package.ecosystem)})`, cat: d.std[std], where: d.file || '' })),
  ].sort((a, b) => SEVERITY[a.sev].order - SEVERITY[b.sev].order);
  // «Qué hacer ahora» en papel: la misma tabla, partida en las tres tandas (sin repetir la lista)
  const tierOf = (sev) => (sev === 'critical' || sev === 'high' ? 'now' : sev === 'medium' ? 'soon' : sev ? 'later' : null);
  const summaryTable = rows.length ? `
  <h2>${t('Resumen de problemas', 'Summary of problems')}</h2>
  <table class="pr-sum">
    <colgroup><col style="width:6%"><col style="width:11%"><col style="width:38%"><col style="width:20%"><col style="width:25%"></colgroup>
    <thead><tr><th>Ref.</th><th>${t('Gravedad', 'Severity')}</th><th>${t('Problema', 'Problem')}</th><th>${t('Categoría', 'Category')}</th><th>${t('Dónde', 'Where')}</th></tr></thead>
    <tbody>${rows.map((r, i) => `${tierOf(r.sev) !== tierOf(rows[i - 1]?.sev) ? `<tr class="pr-step"><th colspan="5">${STEP_TITLE[tierOf(r.sev)]()}</th></tr>` : ''}<tr>
      <td class="n"><b>${r.id}</b></td><td>${badge(r.sev)}</td>
      <td>${esc(r.title)}</td><td>${esc(catName(r.cat))}</td><td class="m">${esc(r.where)}</td></tr>`).join('')}</tbody>
  </table>
  ${report.findings.some((f) => f.conf === 'low') ? `<p class="mut">${esc(stepsOutro(true))}</p>` : ''}` : `<h2>${t('Resumen de problemas', 'Summary of problems')}</h2><p>${t('No se ha encontrado ningún problema.', 'No problems were found.')}</p>`;

  const detail = code.length ? `
  <h2>${t('Detalle y cómo solucionarlo', 'Details and how to fix them')}</h2>
  ${code.map((g, i) => {
    const withFile = g.items.filter((f) => f.file);
    const first = withFile.find((f) => f.snippet);
    const impact = explainFor(g)?.impact || S.cats[g.std[std]]?.plain;
    // Misma tarjeta que la web (.group / .g-body), ya desplegada
    return `<section class="pr-item sev-${g.sev}">
      <div class="pr-item-head">
        <span class="pr-ref">P${i + 1}</span> ${badge(g.sev)}
        <div><h3>${esc(g.title)}</h3>
        ${termFor(g) ? `<p class="pr-term">${esc(termFor(g))}</p>` : ''}
        <p class="pr-sub">${esc(catName(g.std[std]))} · ${t(`${g.items.length} aparición(es)`, `${g.items.length} occurrence(s)`)}${g.conf === 'low' ? t(' · detección orientativa: revisar a mano', ' · hint-level detection: review by hand') : ''}${g.items.every((f) => f.test) ? t(' · código de pruebas', ' · test code') : ''}</p></div>
      </div>
      <div class="g-body">
      ${uncommittedHtml(g)}
      ${firstStepHtml(g.fix)}
      <div class="pr-keep"><h4>${icon('i-info')} ${t('¿Qué hemos encontrado?', 'What did we find?')}</h4><p>${esc(whatOf(g))}</p></div>
      ${withFile.length ? `<div class="pr-keep"><h4>${icon('i-file')} ${t('Dónde está', 'Where it is')}</h4>
        <ul class="pr-locs">${withFile.slice(0, PRINT_LOCS).map((f) => `<li class="m">${esc(loc(f))}${f.extra ? ` <span class="mut">${t(`(+${f.extra} en el archivo)`, `(+${f.extra} in the file)`)}</span>` : ''}</li>`).join('')}</ul>
        ${withFile.length > PRINT_LOCS ? `<p class="mut">${t(`… y ${withFile.length - PRINT_LOCS} más.`, `… and ${withFile.length - PRINT_LOCS} more.`)}</p>` : ''}
        ${first ? `<pre class="code">${first.snippet.map((l) => `<span class="ln${l.hit ? ' hit' : ''}"><i>${l.n}</i>${esc(l.text) || ' '}</span>`).join('')}</pre>` : ''}</div>` : ''}
      ${impact ? `<div class="pr-keep"><h4>${icon('i-alert')} ${t('¿Qué podría pasar?', 'What could happen?')}</h4><p>${esc(impact)}</p></div>` : ''}
      <div class="fix pr-keep"><h4>${icon('i-bulb')} ${t('Cómo solucionarlo', 'How to fix it')}</h4>
      <ol>${g.fix.map((x) => `<li>${esc(x)}</li>`).join('')}</ol></div>
      ${checkHtml(g)}
      ${prMore(g)}
      </div>
    </section>`;
  }).join('')}` : '';

  const depsTable = deps.length ? `
  <h2>${t('Librerías con vulnerabilidades conocidas', 'Libraries with known vulnerabilities')}</h2>
  <p class="mut">${t('Actualiza primero las críticas y altas, y las librerías directas: muchas indirectas se corrigen solas al actualizar las directas.', 'Update the critical and high ones first, and the direct libraries: many indirect ones are fixed by updating the direct ones.')}</p>
  <table>
    <colgroup><col style="width:6%"><col style="width:11%"><col style="width:20%"><col style="width:10%"><col style="width:10%"><col style="width:29%"><col style="width:14%"></colgroup>
    <thead><tr><th>Ref.</th><th>${t('Gravedad', 'Severity')}</th><th>${t('Librería', 'Library')}</th><th>${t('Versión', 'Version')}</th><th>${t('Tipo', 'Type')}</th><th>${t('Fallos publicados', 'Published flaws')}</th><th>${t('Actualizar a', 'Update to')}</th></tr></thead>
    <tbody>${deps.map((d, i) => {
      const p = d.package;
      const fix = d.advisories.map((a) => a.fixed).filter(Boolean).sort(cmpV).pop();
      return `<tr><td class="n"><b>L${i + 1}</b></td><td>${badge(d.sev)}</td><td><b>${esc(p.name)}</b><br><span class="mut">${esc(ecosystemLabel(p.ecosystem))}</span></td>
        <td class="m">${esc(p.version)}</td><td>${p.direct === true ? t('Directa', 'Direct') : p.direct === false ? t('Indirecta', 'Indirect') : '—'}</td>
        <td class="m">${d.advisories.map((a) => `<span style="white-space:nowrap">${esc(a.aliases[0] || a.id)}</span>`).join(', ')}</td><td class="m"><b>${fix ? esc(fix) : '—'}</b></td></tr>`;
    }).join('')}</tbody>
  </table>` : '';

  const ignored = report.suppressed.length ? `
  <h2>${t('Hallazgos ignorados a propósito', 'Deliberately ignored findings')}</h2>
  <table><colgroup><col style="width:11%"><col style="width:25%"><col style="width:20%"><col style="width:22%"><col style="width:22%"></colgroup>
    <thead><tr><th>${t('Gravedad', 'Severity')}</th><th>${t('Problema', 'Problem')}</th><th>${t('Dónde', 'Where')}</th><th>${t('Ignorado en', 'Ignored in')}</th><th>${t('Motivo', 'Reason')}</th></tr></thead>
    <tbody>${report.suppressed.map((f) => `<tr><td>${badge(f.sev)}</td><td>${esc(f.title)}</td><td class="m">${esc(loc(f))}</td>
      <td>${f.suppressed.by === 'inline' ? t('Comentario en el código', 'Comment in the code') : `<span class="m">${esc(f.suppressed.where)}</span>`}</td><td>${esc(f.suppressed.reason || '—')}</td></tr>`).join('')}</tbody></table>` : '';

  const asideTable = report.aside.length ? `
  <h2>${t('En pruebas, ejemplos y documentación', 'In tests, examples and documentation')}</h2>
  <p class="mut">${t('No cuentan en la puntuación: es código que no llega a producción.', 'Not counted in the score: this code does not reach production.')}</p>
  <table><colgroup><col style="width:12%"><col style="width:44%"><col style="width:30%"><col style="width:14%"></colgroup>
    <thead><tr><th>${t('Gravedad', 'Severity')}</th><th>${t('Problema', 'Problem')}</th><th>${t('Dónde', 'Where')}</th><th>${t('Tipo', 'Type')}</th></tr></thead>
    <tbody>${report.aside.map((f) => `<tr><td>${badge(f.sev)}</td><td>${esc(f.title)}</td><td class="m">${esc(loc(f))}</td><td>${esc(WHERE_LABEL[f.where])}</td></tr>`).join('')}</tbody></table>` : '';

  const usedCats = [...new Set(report.findings.map((f) => f.std[std]))].filter((k) => k !== 'OTRO').sort();
  const cats = usedCats.length ? `
  <h2>${t('Qué significa cada categoría', 'What each category means')} (${esc(S.title)})</h2>
  <div class="pr-cats">${usedCats.map((k) => `<div><b>${esc(catName(k))}</b><span>${esc(S.cats[k].plain)}</span></div>`).join('')}</div>` : '';

  const scope = `
  <h2>${t('Qué cubre este análisis', 'What this scan covers')}</h2>
  <p>${t(`Análisis estático automático de ${meta.scannedFiles} archivos${meta.lines ? ` (unas ${num(meta.lines)} líneas)` : ''} con reglas para los principales lenguajes y archivos de configuración, búsqueda de secretos${meta.depsSkipped ? '. Las librerías no se han consultado en OSV.dev' : ` y comparación de ${meta.deps || 0} librerías con la base pública OSV.dev`}.`,
    `Automatic static analysis of ${meta.scannedFiles} files${meta.lines ? ` (about ${num(meta.lines)} lines)` : ''} with rules for the main languages and configuration files, a search for secrets${meta.depsSkipped ? '. The libraries were not looked up on OSV.dev' : ` and a comparison of ${meta.deps || 0} libraries against the public OSV.dev database`}.`)}</p>
  <p class="mut">${t('Detecta patrones de riesgo, pero puede dar falsos positivos y no encuentra fallos de lógica de negocio. Es una primera revisión: no sustituye a una auditoría de seguridad profesional.', 'It detects risky patterns, but it can give false positives and does not find business-logic flaws. It is a first review: it does not replace a professional security audit.')}</p>`;

  const legend = `
  <div class="pr-keep pr-legend"><h4>${t('Qué significa cada gravedad', 'What each severity means')}</h4>
  <ul>${SEV_KEYS.map((k) => `<li>${badge(k)} ${esc(SEVERITY[k].plain)}</li>`).join('')}</ul></div>`;
  return `<div class="pr">${head}${siteFlowHtml(meta)}${summaryTable}${detail}${depsTable}${asideTable}${ignored}${legend}${cats}${scope}</div>`;
}

/** Diagrama web → repositorio → qué se revisó, para el PDF (en la web lo dice la nota de arriba). */
function siteFlowHtml(meta) {
  if (!meta.site) return '';
  const via = { pages: t('GitHub Pages', 'GitHub Pages'), homepage: t('enlace confirmado', 'confirmed link'), link: t('único enlace, sin confirmar', 'only link, unconfirmed') }[meta.site.via];
  return `<div class="pr-flow pr-keep">
    <div class="pr-node"><b>${esc(new URL(meta.site.url).host)}</b><span>${t('Web publicada', 'Published website')}${meta.site.read ? '' : t(' (no se pudo leer)', ' (could not be read)')}</span></div>
    <div class="pr-arrow"><span>${esc(via)}</span></div>
    <div class="pr-node"><b>${esc(meta.target)}</b><span>${t(`Repositorio · ${meta.scannedFiles} archivos analizados`, `Repository · ${meta.scannedFiles} files scanned`)}</span></div>
  </div>`;
}

// Se genera justo antes de imprimir (botón PDF o Ctrl+P) y solo si se está viendo el informe.
let titleBeforePrint = null;
window.addEventListener('beforeprint', () => {
  if (!report || $('#view-report').hidden) { $('#print-report').innerHTML = ''; return; }
  $('#print-report').innerHTML = printDoc();
  // Puede llegar más de un "beforeprint" antes del "afterprint": guardar el título original solo una vez
  if (titleBeforePrint === null) titleBeforePrint = document.title;
  document.title = fileBase(); // nombre sugerido para el PDF
});
window.addEventListener('afterprint', () => {
  $('#print-report').innerHTML = '';
  if (titleBeforePrint !== null) { document.title = titleBeforePrint; titleBeforePrint = null; }
});

// ───────── Guía ─────────
let guideStd = null;
function renderGuide(which = guideStd || std) {
  if (which === guideStd) return;
  guideStd = which;
  const S = STANDARDS[which];
  $$('.guide-tab').forEach((b) => b.setAttribute('aria-selected', b.dataset.std === which));
  $('#guide-title').textContent = t(`Guía ${S.title} explicada`, `${S.title} guide, explained`);
  $('#guide-lead').textContent = GUIDE_LEAD[which];
  $('#guide-list').innerHTML = Object.entries(S.cats).filter(([code]) => code !== 'OTRO').map(([code, c]) => `
    <article class="card guide-card">
      <div class="guide-icon">${icon(c.icon)}</div>
      <p class="eyebrow">${esc(c.official)}</p>
      <h2>${code} · ${esc(c.name)}</h2>
      <p>${esc(c.define)}</p>
      <h3>${t('Cómo prevenirlo', 'How to prevent it')}</h3>
      <ul>${c.tips.map((tip) => `<li>${icon('i-check')} ${esc(tip)}</li>`).join('')}</ul>
      ${c.manual ? `<p class="muted small">${icon('i-info')} ${t('RepoShield no puede detectar este riesgo leyendo el código: conviene revisarlo a mano.', 'RepoShield cannot detect this risk by reading the code: it should be reviewed by hand.')}</p>` : ''}
    </article>`).join('');
}

const GUIDE_LEAD = {
  web: t('OWASP es una organización sin ánimo de lucro que publica la lista de los 10 riesgos de seguridad más importantes en aplicaciones web. Así se explican:', 'OWASP is a non-profit organization that publishes the list of the 10 most important security risks in web applications. Here they are, explained:'),
  api: t('Las APIs (los puntos de acceso que usan las apps y otros servicios para comunicarse con el servidor) tienen riesgos propios. Esta es la lista de OWASP para APIs:', 'APIs (the entry points that apps and other services use to communicate with the server) have risks of their own. This is the OWASP list for APIs:'),
  mobile: t('Las apps de Android e iOS se instalan en el móvil de cualquiera, así que todo lo que llevan dentro puede examinarse. Esta es la lista de OWASP para apps móviles:', 'Android and iOS apps are installed on anyone\'s phone, so everything inside them can be examined. This is the OWASP list for mobile apps:'),
};
$$('.guide-tab').forEach((b) => b.addEventListener('click', () => renderGuide(b.dataset.std)));

// ───────── PWA ─────────
let deferredInstall = null;
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); deferredInstall = e; $('#install-btn').hidden = false; });
$('#install-btn').addEventListener('click', async () => {
  if (!deferredInstall) return;
  deferredInstall.prompt();
  await deferredInstall.userChoice;
  deferredInstall = null;
  $('#install-btn').hidden = true;
});
// En la app de escritorio los archivos ya son locales, y el service worker guardaría en caché los de las carpetas analizadas
if ('serviceWorker' in navigator && location.protocol !== 'file:' && !desktop) {
  navigator.serviceWorker.register('sw.js').catch((e) => console.warn('Service worker no registrado', e));
}

// ───────── Idioma ─────────
// La página se escribe en español; en inglés se cambian los textos marcados con data-en*.
function applyLang() {
  document.documentElement.lang = lang;
  if (lang !== 'en') return;
  document.title = 'RepoShield · OWASP security scan';
  $('meta[name="description"]').content = 'Scan your GitHub repositories for security issues against the OWASP Top 10 and learn how to fix each problem.';
  $$('[data-en]').forEach((el) => { el.textContent = el.dataset.en; });
  $$('[data-en-html]').forEach((el) => { el.innerHTML = el.dataset.enHtml; }); // textos propios de index.html
  for (const attr of ['placeholder', 'aria-label', 'title', 'lang']) {
    const key = `en${attr.replace(/(^|-)(\w)/g, (_, __, c) => c.toUpperCase())}`;
    $$(`[data-en-${attr}]`).forEach((el) => el.setAttribute(attr, el.dataset[key]));
  }
}
applyLang();
// Cambiar de idioma recarga la página; un informe abierto se vuelve a generar en el idioma nuevo
document.querySelectorAll('.lang-btn').forEach((b) => b.addEventListener('click', () => {
  saveLang(lang === 'en' ? 'es' : 'en');
  if (report && !$('#view-report').hidden && !report.meta.input?.startsWith('local:')) sessionStorage.setItem('rs-rescan', '1');
  location.reload();
}));

// ───────── Arranque ─────────
try { $('#token-input').value = sessionStorage.getItem('rs-token') || ''; } catch { /* sin almacenamiento */ }
const params = new URLSearchParams(location.search);
report = store.get('rs-last', null);
refreshScans();
// Un informe se guarda en el idioma en que se generó: en otro idioma no se muestra (se vuelve a analizar)
if (report && (report.meta.lang || 'es') !== lang) report = null;
let rescan = false;
try { rescan = sessionStorage.getItem('rs-rescan') === '1'; sessionStorage.removeItem('rs-rescan'); } catch { /* sin almacenamiento */ }
if (report) { try { std = defaultStd(report.meta); renderReport(); } catch { report = null; } }
const lastScan = store.get('rs-history', [])[0];
if (rescan && !report && lastScan) startScan(lastScan.input, lastScan.types);
else if (params.get('repo')) {
  const types = parseTypes(params.get('tipo'));
  $('#repo-input').value = params.get('repo');
  startScan(params.get('repo'), types);
}
else route();
