// Gráficos SVG sin dependencias. Los colores salen de variables CSS (--sev-*),
// así que el modo oscuro se ajusta solo. La gravedad siempre va acompañada de
// texto e icono: el color nunca es el único indicador.
import { OWASP, SEVERITY, SEV_KEYS } from './owasp.js';
import { t } from './i18n.js';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/** Indicador semicircular de puntuación 0-100. */
export function gauge(score, grade, verdict) {
  const r = 80, cx = 100, cy = 96, len = Math.PI * r;
  const tone = verdict === 'fail' ? 'critical' : verdict === 'warn' ? 'high' : score >= 90 ? 'good' : 'medium';
  const color = tone === 'good' ? 'var(--good)' : `var(--sev-${tone})`;
  const arc = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`;
  return `
  <svg viewBox="0 0 200 116" class="gauge" role="img" aria-label="${t(`Puntuación de seguridad ${score} sobre 100, nota ${grade}`, `Security score ${score} out of 100, grade ${grade}`)}">
    <path d="${arc}" fill="none" stroke="var(--track)" stroke-width="14" stroke-linecap="round"/>
    <path d="${arc}" fill="none" stroke="${color}" stroke-width="14" stroke-linecap="round"
      stroke-dasharray="${len}" stroke-dashoffset="${len}" class="gauge-fill" style="--target:${len * (1 - score / 100)}"/>
    <text x="${cx}" y="${cy - 18}" text-anchor="middle" class="gauge-score">${score}</text>
    <text x="${cx}" y="${cy + 4}" text-anchor="middle" class="gauge-sub">${t('de 100 · nota', 'out of 100 · grade')} ${esc(grade)}</text>
  </svg>`;
}

/** Anillo con la distribución por gravedad. */
export function donut(bySev) {
  const total = SEV_KEYS.reduce((a, k) => a + bySev[k], 0);
  const r = 64, cx = 80, cy = 80, sw = 22, C = 2 * Math.PI * r;
  if (!total) {
    return `<svg viewBox="0 0 160 160" class="donut" role="img" aria-label="${t('Sin hallazgos', 'No findings')}">
      <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--good)" stroke-width="${sw}"/>
      <text x="${cx}" y="${cy + 2}" text-anchor="middle" class="donut-total">0</text>
      <text x="${cx}" y="${cy + 22}" text-anchor="middle" class="donut-sub">${t('hallazgos', 'findings')}</text></svg>`;
  }
  const gap = 2; // separación de 2px entre segmentos
  let off = 0;
  const segs = SEV_KEYS.filter((k) => bySev[k]).map((k) => {
    const L = (bySev[k] / total) * C;
    const dash = Math.max(L - gap, 0.5);
    const s = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--sev-${k})" stroke-width="${sw}"
      stroke-dasharray="${dash} ${C - dash}" stroke-dashoffset="${-off}" transform="rotate(-90 ${cx} ${cy})"
      class="donut-seg" data-tip="${esc(SEVERITY[k].label)}: ${bySev[k]} (${Math.round((bySev[k] / total) * 100)} %)" data-sev="${k}" tabindex="0"/>`;
    off += L;
    return s;
  });
  return `<svg viewBox="0 0 160 160" class="donut" role="img" aria-label="${t('Hallazgos por gravedad', 'Findings by severity')}: ${SEV_KEYS.map((k) => `${SEVERITY[k].label} ${bySev[k]}`).join(', ')}">
    ${segs.join('')}
    <text x="${cx}" y="${cy + 6}" text-anchor="middle" class="donut-total">${total}</text>
    <text x="${cx}" y="${cy + 26}" text-anchor="middle" class="donut-sub">${t('hallazgos', 'findings')}</text>
  </svg>`;
}

/** Barras horizontales apiladas por categoría de una lista OWASP (en el orden de la lista). */
export function categoryBars(byCat, cats = OWASP) {
  const sum = (c) => SEV_KEYS.reduce((a, k) => a + (byCat[c]?.[k] || 0), 0);
  const entries = Object.entries(cats).filter(([code]) => code !== 'OTRO' || sum(code));
  const max = Math.max(1, ...entries.map(([c]) => sum(c)));
  return `<ul class="catbars" role="list">${entries.map(([code, cat]) => {
    const counts = byCat[code] || {};
    const total = sum(code);
    const label = code === 'OTRO' ? '' : code;
    const segs = SEV_KEYS.filter((k) => counts[k]).map((k) =>
      `<span class="seg" style="flex-grow:${counts[k]};background:var(--sev-${k})" data-tip="${esc(label || cat.name)} · ${esc(SEVERITY[k].label)}: ${counts[k]}"></span>`).join('');
    const worst = SEV_KEYS.find((k) => counts[k]);
    return `<li>
      <button class="catrow ${total ? '' : 'empty'}" data-cat="${code}" aria-label="${esc(label)} ${esc(cat.name)}: ${t(`${total} hallazgos${!total && cat.manual ? ', requiere revisión manual' : ''}. Pulsa para filtrar`, `${total} findings${!total && cat.manual ? ', needs a manual review' : ''}. Click to filter`)}">
        <svg class="ico" aria-hidden="true"><use href="#${cat.icon}"/></svg>
        <span class="catname">${label ? `<b>${label}</b> ` : ''}${esc(cat.name)}</span>
        <span class="track"><span class="bar" style="width:${(total / max) * 100}%">${segs}</span></span>
        <span class="catcount">${total ? total : cat.manual ? `<span class="manual" data-tip="${t('No se puede comprobar con análisis estático: revísalo a mano', 'Cannot be checked with static analysis: review it by hand')}">Manual</span>` : '<svg class="ico ok" aria-hidden="true"><use href="#i-check"/></svg>'}</span>
      </button>
      ${worst ? `<span class="sr-only">${t('Gravedad máxima', 'Highest severity')}: ${SEVERITY[worst].label}</span>` : ''}
    </li>`;
  }).join('')}</ul>`;
}

/** Puntuación de cada análisis en el tiempo (de más antiguo a más reciente), con la nota en cada punto. */
export function scoreLine(points) {
  const W = 1000, H = 240, L = 34, R = 16, T = 14, B = 26; // ancho: así el texto queda a su tamaño en pantalla
  const x = (i) => (points.length < 2 ? (L + W - R) / 2 : L + (i * (W - L - R)) / (points.length - 1));
  const y = (s) => T + ((100 - s) * (H - T - B)) / 100;
  const grid = [0, 50, 75, 90, 100].map((s) => `<line x1="${L}" x2="${W - R}" y1="${y(s)}" y2="${y(s)}" class="sl-grid"/><text x="${L - 6}" y="${y(s) + 3}" text-anchor="end" class="sl-axis">${s}</text>`).join('');
  const path = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.score).toFixed(1)}`).join(' ');
  const dots = points.map((p, i) => `<circle cx="${x(i)}" cy="${y(p.score)}" r="5" class="sl-dot" tabindex="0" data-tip="${esc(p.label)}: ${p.score} (${esc(p.grade)})"/>`).join('');
  const first = points[0], last = points[points.length - 1];
  return `<svg viewBox="0 0 ${W} ${H}" class="score-line" role="img" aria-label="${t(`Puntuación en ${points.length} análisis: de ${first.score} a ${last.score}`, `Score over ${points.length} scans: from ${first.score} to ${last.score}`)}">
    ${grid}<path d="${path}" class="sl-path"/>${dots}
    <text x="${L}" y="${H - 6}" class="sl-axis">${esc(first.label)}</text>
    ${points.length > 1 ? `<text x="${W - R}" y="${H - 6}" text-anchor="end" class="sl-axis">${esc(last.label)}</text>` : ''}
  </svg>`;
}

/** Tooltip compartido para cualquier elemento con data-tip. */
export function attachTooltips(root) {
  let tip = document.getElementById('chart-tip');
  if (!tip) {
    tip = document.createElement('div');
    tip.id = 'chart-tip';
    tip.setAttribute('role', 'tooltip');
    document.body.appendChild(tip);
  }
  const show = (el, x, y) => {
    tip.textContent = el.dataset.tip;
    tip.style.opacity = '1';
    const w = tip.offsetWidth;
    tip.style.left = `${Math.min(window.innerWidth - w - 8, Math.max(8, x - w / 2))}px`;
    tip.style.top = `${y - tip.offsetHeight - 12}px`;
  };
  const hide = () => { tip.style.opacity = '0'; };
  root.addEventListener('pointermove', (e) => {
    const el = e.target.closest('[data-tip]');
    if (el) show(el, e.clientX, e.clientY); else hide();
  });
  root.addEventListener('pointerleave', hide);
  root.addEventListener('focusin', (e) => {
    const el = e.target.closest('[data-tip]');
    if (el) { const b = el.getBoundingClientRect(); show(el, b.left + b.width / 2, b.top); }
  });
  root.addEventListener('focusout', hide);
}

export { esc };
