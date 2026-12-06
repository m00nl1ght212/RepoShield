// Carpeta local (solo en la app de escritorio): la ventana de Electron sirve la lista de archivos
// y su contenido en app://folder/<clave>/…, así el worker los lee con fetch igual que los de GitHub.
import { ScanError } from './github.js';
import { t } from './i18n.js';

export class LocalSource {
  constructor({ base, name, path }) {
    this.base = new URL(base);
    this.name = name;
    this.path = path;
  }

  /** Lista de archivos (los que git subiría si es un repositorio) y, si lo hay, rama y commit. */
  async load() {
    let r;
    try { r = await fetch(this.base); } catch { r = null; }
    if (!r?.ok) throw new ScanError(t('No se pudo leer la carpeta.', 'The folder could not be read.'), t('Comprueba que sigue existiendo y vuelve a elegirla.', 'Check that it still exists and choose it again.'));
    const { files, git } = await r.json();
    return {
      fullName: this.name,
      description: this.path,
      htmlUrl: null,
      private: true,
      branch: git?.branch || null,
      sha: git?.sha || null,
      git: !!git,
      subPath: '',
      truncated: false,
      files,
    };
  }

  async fetchText(path) {
    const r = await fetch(new URL(path.split('/').map(encodeURIComponent).join('/'), this.base));
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.text();
  }

  blobUrl() { return null; }
}
