// Historial de análisis: cada informe completo, para ver cómo evoluciona un proyecto.
// En el navegador va en IndexedDB; en la app de escritorio, en un SQLite del proceso principal
// (electron/history.js), al que se llega por IPC. Las dos partes ofrecen las mismas cinco funciones.
//
// Una entrada de la lista: { id, target, date, score, grade, verdict, bySev, keys }.
// keys: una clave por hallazgo (regla y archivo), para contar qué se arregló y qué es nuevo entre dos análisis.

export const PER_TARGET = 30; // se borran los más antiguos de cada proyecto

export function entryOf(report) {
  const { meta, summary } = report;
  return {
    target: meta.target, date: meta.scannedAt, score: summary.score, grade: summary.grade, verdict: summary.verdict,
    bySev: summary.bySev, keys: report.findings.map((f) => `${f.rule}|${f.file || ''}`),
  };
}

/** Qué cambió de un análisis al siguiente: claves que ya no están (arreglado) y que no estaban (nuevo). */
export function diffKeys(before, after) {
  const count = (keys) => keys.reduce((m, k) => m.set(k, (m.get(k) || 0) + 1), new Map());
  const a = count(before), b = count(after);
  let fixed = 0, added = 0;
  for (const [k, n] of a) fixed += Math.max(0, n - (b.get(k) || 0));
  for (const [k, n] of b) added += Math.max(0, n - (a.get(k) || 0));
  return { fixed, added };
}

// ───────── Navegador: IndexedDB (dos almacenes: la lista ligera y los informes completos) ─────────
let dbp = null;
function db() {
  dbp ||= new Promise((ok, ko) => {
    const req = indexedDB.open('reposhield', 1);
    req.onupgradeneeded = () => {
      const s = req.result.createObjectStore('scans', { keyPath: 'id', autoIncrement: true });
      s.createIndex('target', 'target');
      req.result.createObjectStore('reports');
    };
    req.onsuccess = () => ok(req.result);
    req.onerror = () => ko(req.error);
  });
  return dbp;
}
const done = (tx) => new Promise((ok, ko) => { tx.oncomplete = ok; tx.onerror = tx.onabort = () => ko(tx.error); });
const result = (req) => new Promise((ok, ko) => { req.onsuccess = () => ok(req.result); req.onerror = () => ko(req.error); });

const idb = {
  async add(report) {
    const d = await db();
    const entry = entryOf(report);
    const old = (await result(d.transaction('scans').objectStore('scans').index('target').getAll(entry.target))).sort((x, y) => x.id - y.id);
    const tx = d.transaction(['scans', 'reports'], 'readwrite');
    const id = await result(tx.objectStore('scans').add(entry));
    tx.objectStore('reports').put(report, id);
    for (const x of old.slice(0, Math.max(0, old.length + 1 - PER_TARGET))) { tx.objectStore('scans').delete(x.id); tx.objectStore('reports').delete(x.id); }
    await done(tx);
    return id;
  },
  async list() { return (await result((await db()).transaction('scans').objectStore('scans').getAll())).sort((a, b) => a.id - b.id); },
  async get(id) { return (await result((await db()).transaction('reports').objectStore('reports').get(id))) || null; },
  async remove(id) {
    const tx = (await db()).transaction(['scans', 'reports'], 'readwrite');
    tx.objectStore('scans').delete(id); tx.objectStore('reports').delete(id);
    await done(tx);
  },
  async clear() {
    const tx = (await db()).transaction(['scans', 'reports'], 'readwrite');
    tx.objectStore('scans').clear(); tx.objectStore('reports').clear();
    await done(tx);
  },
};

const app = globalThis.window?.reposhieldDesktop?.history;
export const scans = app ? { ...app, add: (report) => app.add(entryOf(report), JSON.stringify(report)) } : idb;
