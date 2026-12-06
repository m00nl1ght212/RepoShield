// Idioma de la interfaz y de los informes: español o inglés.
// En la página se lee al cargar (lo elegido, o el idioma del navegador); el worker lo recibe con cada análisis.
export const LANGS = ['es', 'en'];
const KEY = 'rs-lang';

function initial() {
  try { const s = localStorage.getItem(KEY); if (LANGS.includes(s)) return s; } catch { /* sin almacenamiento */ }
  return /^es\b/i.test(globalThis.navigator?.language || '') ? 'es' : 'en';
}

export let lang = initial();
export function setLang(l) { if (LANGS.includes(l)) lang = l; }
/** Guarda la elección para las próximas visitas. */
export function saveLang(l) { setLang(l); try { localStorage.setItem(KEY, l); } catch { /* solo esta visita */ } }
/** El texto en el idioma actual: t('Analizar', 'Scan'). */
export const t = (es, en) => (lang === 'en' ? en : es);
/** Números con el separador del idioma: 1.000 / 1,000. */
export const num = (n) => Number(n).toLocaleString(lang === 'en' ? 'en-US' : 'es-ES');
