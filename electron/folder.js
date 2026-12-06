// Lista y lectura segura de una carpeta del equipo. La usan la app de escritorio (electron/main.js)
// y el comprobador de línea de órdenes (tools/check.mjs), para que las dos vean los mismos archivos.
const { execFile } = require('node:child_process');
const fs = require('node:fs/promises');
const path = require('node:path');

// Sin git, no se recorren: pesan mucho y no son código del proyecto (las versiones se leen de los manifiestos)
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.tox', '.mypy_cache', '.pytest_cache', '.gradle', '.idea', 'Pods', 'target']);
const MAX_FILES = 50_000;

/** Ruta real de rel dentro de root, o null si se sale (../, enlaces simbólicos hacia fuera…). */
async function inside(root, rel) {
  try {
    const real = await fs.realpath(path.join(root, rel));
    return real === root || real.startsWith(root + path.sep) ? real : null;
  } catch {
    return null;
  }
}

// La carpeta puede ser de un desconocido, y su .git/config puede pedir a git que ejecute programas.
// Solo se usan órdenes que no los ejecutan (ls-files y rev-parse; no status ni diff, que aplican los
// filtros «clean» del repo), y con core.fsmonitor desactivado: la opción de la línea de órdenes manda.
const git = (cwd, args) => new Promise((resolve) => {
  execFile('git', ['-c', 'core.fsmonitor=false', '-C', cwd, ...args], { maxBuffer: 64 * 1024 * 1024 }, (err, out) => resolve(err ? null : out));
});

async function walk(root, rel = '', out = []) {
  for (const e of await fs.readdir(path.join(root, rel), { withFileTypes: true })) {
    if (out.length >= MAX_FILES) break;
    const p = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory() && !SKIP_DIRS.has(e.name)) await walk(root, p, out);
    else if (e.isFile()) out.push(p);
  }
  return out;
}

/**
 * Archivos de la carpeta: en un repositorio git, los que se subirían (con los cambios sin confirmar).
 * «untracked»: aún no está en ningún commit, así que un secreto en él todavía no ha llegado al historial.
 */
async function listFolder(root) {
  const split = (out) => out.split('\0').filter(Boolean);
  const [tracked, others] = await Promise.all([
    git(root, ['ls-files', '-z', '--cached']), git(root, ['ls-files', '-z', '--others', '--exclude-standard']),
  ]);
  const listed = tracked !== null && others !== null;
  const untracked = new Set(listed ? split(others) : []);
  const rels = listed ? [...split(tracked), ...untracked].slice(0, MAX_FILES) : await walk(root);
  const files = [];
  for (let i = 0; i < rels.length; i += 200) {
    const stats = await Promise.all(rels.slice(i, i + 200).map((p) => fs.lstat(path.join(root, p)).catch(() => null)));
    stats.forEach((s, j) => {
      const p = rels[i + j];
      if (s?.isFile()) files.push(untracked.has(p) ? { path: p, size: s.size, untracked: true } : { path: p, size: s.size });
    });
  }
  let info = null;
  if (listed) {
    const [branch, sha] = await Promise.all([git(root, ['rev-parse', '--abbrev-ref', 'HEAD']), git(root, ['rev-parse', 'HEAD'])]);
    info = { branch: branch?.trim() || null, sha: sha?.trim() || null };
  }
  return { files, git: info };
}

module.exports = { inside, listFolder };
