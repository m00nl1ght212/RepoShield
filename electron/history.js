// Historial de análisis de la app de escritorio: un archivo SQLite en la carpeta de datos de la app
// (node:sqlite, incluido en Electron, sin dependencias). Lo que llega de la página se comprueba aquí:
// solo números como id y un informe JSON con su resumen, de un tamaño máximo.
const { DatabaseSync } = require('node:sqlite');

const PER_TARGET = 30; // como PER_TARGET en js/history.js
const MAX_REPORT = 20 * 1024 * 1024;

function openHistory(file) {
  const db = new DatabaseSync(file);
  db.exec(`CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, entry TEXT NOT NULL, report TEXT NOT NULL)`);
  db.exec('CREATE INDEX IF NOT EXISTS scans_target ON scans(target)');
  const row = (r) => ({ ...JSON.parse(r.entry), id: r.id });
  const validId = (id) => Number.isSafeInteger(id) && id > 0;

  return {
    add(entry, report) {
      if (!entry || typeof entry.target !== 'string' || !entry.target || typeof report !== 'string' || report.length > MAX_REPORT) return null;
      JSON.parse(report); // que sea JSON de verdad: si no, lanza y no se guarda
      const { target, date, score, grade, verdict, bySev, keys } = entry;
      const clean = JSON.stringify({ target, date: String(date), score: Number(score), grade: String(grade), verdict: String(verdict), bySev: Object(bySev), keys: Array.isArray(keys) ? keys.map(String) : [] });
      const id = Number(db.prepare('INSERT INTO scans (target, entry, report) VALUES (?, ?, ?)').run(target, clean, report).lastInsertRowid);
      db.prepare(`DELETE FROM scans WHERE target = ? AND id NOT IN (SELECT id FROM scans WHERE target = ? ORDER BY id DESC LIMIT ?)`).run(target, target, PER_TARGET);
      return id;
    },
    list() { return db.prepare('SELECT id, entry FROM scans ORDER BY id').all().map(row); },
    get(id) {
      if (!validId(id)) return null;
      const r = db.prepare('SELECT report FROM scans WHERE id = ?').get(id);
      return r ? JSON.parse(r.report) : null;
    },
    remove(id) { if (validId(id)) db.prepare('DELETE FROM scans WHERE id = ?').run(id); },
    clear() { db.exec('DELETE FROM scans'); },
    close() { db.close(); },
  };
}

module.exports = { openHistory };
