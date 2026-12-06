// Acceso a repositorios de GitHub desde el navegador (API REST + raw.githubusercontent.com).

import { t } from './i18n.js';
const API = 'https://api.github.com';

export class ScanError extends Error {
  // code: 'rate-limit', 'bad-token' o 'not-found', para que la pantalla de error ofrezca pegar un token
  constructor(message, hint, code) { super(message); this.hint = hint; this.code = code; }
}

/** Interpreta lo que escribe el usuario: URL completa, SSH o "usuario/repo". */
export function parseRepoInput(input) {
  const s = String(input || '').trim().replace(/\/+$/, '');
  let m = s.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^?#]+))?(?:[?#].*)?$/i);
  if (m) return { owner: m[1], repo: m[2], ref: m[3] ? decodeURIComponent(m[3]) : null };
  m = s.match(/^git@github\.com:([\w.-]+)\/([\w.-]+?)(?:\.git)?$/i);
  if (m) return { owner: m[1], repo: m[2], ref: null };
  m = s.match(/^([\w.-]+)\/([\w.-]+)$/);
  if (m) return { owner: m[1], repo: m[2], ref: null };
  return null;
}

/** Como parseRepoInput, pero también traduce una web de GitHub Pages (usuario.github.io/repo) a su repositorio. */
export function parseTarget(input) {
  const target = parseRepoInput(input);
  if (target) return target;
  const pages = String(input || '').trim().match(/^(?:https?:\/\/)?([\w-]+)\.github\.io(?:\/([\w.-]+))?/i);
  return pages ? { owner: pages[1], repo: pages[2] || `${pages[1]}.github.io`, ref: null } : null;
}

// Rutas de github.com que no son un usuario (github.com/features/…, /sponsors/…, /orgs/…)
const NOT_OWNER = /^(about|apps|collections|contact|customer-stories|enterprise|events|explore|features|login|join|marketplace|new|notifications|orgs|pricing|pulls|issues|readme|resources|search|security|settings|site|solutions|sponsors|topics|trending|users)$/i;

/** Repositorios de GitHub enlazados en una página, del más enlazado al menos. */
export function repoLinks(html) {
  const n = new Map();
  for (const m of String(html || '').matchAll(/(?:^|[^\w.-])github\.com\/([\w-]+)\/([\w.-]+)/gi)) {
    const repo = m[2].replace(/\.git$/i, '').replace(/\.+$/, '');
    if (NOT_OWNER.test(m[1]) || !repo) continue;
    const key = `${m[1]}/${repo}`.toLowerCase();
    n.set(key, { owner: m[1], repo, ref: null, links: (n.get(key)?.links || 0) + 1 });
  }
  return [...n.values()].sort((a, b) => b.links - a.links);
}

export class GitHubSource {
  constructor({ owner, repo, ref }, token) {
    this.owner = owner;
    this.repo = repo;
    this.ref = ref;
    this.token = token || null;
  }

  headers(extra = {}) {
    const h = { Accept: 'application/vnd.github+json', ...extra };
    if (this.token) h.Authorization = `Bearer ${this.token}`;
    return h;
  }

  async api(path) {
    let r;
    try {
      r = await fetch(`${API}${path}`, { headers: this.headers() });
    } catch {
      throw new ScanError(t('No se pudo conectar con GitHub.', 'Could not connect to GitHub.'), t('Comprueba tu conexión a Internet.', 'Check your Internet connection.'));
    }
    if (r.status === 404) {
      throw new ScanError(t('No se encontró el repositorio.', 'Repository not found.'), this.token
        ? t('Revisa que la URL sea correcta y que tu token tenga acceso a ese repositorio.', 'Check that the URL is correct and that your token has access to that repository.')
        : t('Revisa la URL. Si el repositorio es privado, añade un token de GitHub en "Opciones avanzadas".', 'Check the URL. If the repository is private, add a GitHub token under "Advanced options".'), 'not-found');
    }
    if (r.status === 401) throw new ScanError(t('El token de GitHub no es válido o ha caducado.', 'The GitHub token is invalid or has expired.'), t('Genera uno nuevo con permiso de solo lectura (Contents: Read).', 'Generate a new one with read-only permission (Contents: Read).'), 'bad-token');
    if (r.status === 403 || r.status === 429) {
      const reset = Number(r.headers.get('x-ratelimit-reset')) * 1000;
      const when = reset ? t(` Podrás volver a intentarlo a las ${new Date(reset).toLocaleTimeString('es')}.`, ` You can try again at ${new Date(reset).toLocaleTimeString('en')}.`) : '';
      throw new ScanError(t('GitHub ha limitado temporalmente las consultas desde tu conexión.', 'GitHub has temporarily rate-limited requests from your connection.'),
        t(`Sin token se permiten 60 consultas por hora.${when} Con un token gratuito el límite sube a 5.000.`, `Without a token, 60 requests per hour are allowed.${when} With a free token the limit goes up to 5,000.`), 'rate-limit');
    }
    if (!r.ok) throw new ScanError(t(`GitHub respondió con un error (${r.status}).`, `GitHub replied with an error (${r.status}).`), t('Inténtalo de nuevo en unos minutos.', 'Try again in a few minutes.'));
    return r.json();
  }

  /** Metadatos del repo, commit analizado y lista de archivos. */
  async load() {
    // this.meta: la ficha del repositorio, si ya se pidió para confirmar que es el de una web (worker.js)
    const meta = this.meta || await this.api(`/repos/${this.owner}/${this.repo}`);
    this.owner = meta.owner.login;
    this.repo = meta.name;
    const ref = this.ref || meta.default_branch;

    // El ref puede venir como "rama/ruta/dentro" desde una URL /tree/…: probamos prefijos.
    let branch = null, subPath = '';
    const parts = ref.split('/');
    for (let i = parts.length; i > 0 && !branch; i--) {
      const candidate = parts.slice(0, i).join('/');
      try {
        const c = await this.api(`/repos/${this.owner}/${this.repo}/commits/${encodeURIComponent(candidate)}`);
        branch = { name: candidate, sha: c.sha, tree: c.commit.tree.sha, date: c.commit.committer?.date };
        subPath = parts.slice(i).join('/');
      } catch (e) {
        if (i === 1) throw e;
      }
    }

    const tree = await this.api(`/repos/${this.owner}/${this.repo}/git/trees/${branch.tree}?recursive=1`);
    let files = tree.tree.filter((t) => t.type === 'blob').map((t) => ({ path: t.path, size: t.size || 0 }));
    if (subPath) files = files.filter((f) => f.path.startsWith(subPath + '/'));

    this.sha = branch.sha;
    return {
      owner: this.owner,
      repo: this.repo,
      fullName: meta.full_name,
      description: meta.description,
      private: meta.private,
      stars: meta.stargazers_count,
      language: meta.language,
      branch: branch.name,
      sha: branch.sha,
      commitDate: branch.date,
      subPath,
      truncated: !!tree.truncated,
      htmlUrl: meta.html_url,
      files,
    };
  }

  /**
   * Rutas de los archivos con una sola consulta a la API, para adivinar el tipo de proyecto
   * antes de analizar. Las ramas con "/" no se distinguen de una subcarpeta: se toma la primera parte.
   */
  async listPaths() {
    const [ref = 'HEAD', ...sub] = (this.ref || '').split('/').filter(Boolean);
    const tree = await this.api(`/repos/${this.owner}/${this.repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`);
    this.sha = ref; // fetchText acepta también una rama o HEAD
    const prefix = sub.length ? sub.join('/') + '/' : '';
    return tree.tree.filter((t) => t.type === 'blob' && t.path.startsWith(prefix)).map((t) => t.path);
  }

  /** Contenido de texto de un archivo en el commit analizado. */
  async fetchText(path) {
    const enc = path.split('/').map(encodeURIComponent).join('/');
    const url = this.token
      ? `${API}/repos/${this.owner}/${this.repo}/contents/${enc}?ref=${this.sha}`
      : `https://raw.githubusercontent.com/${this.owner}/${this.repo}/${this.sha}/${enc}`;
    const r = await fetch(url, { headers: this.token ? this.headers({ Accept: 'application/vnd.github.raw' }) : {} });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.text();
  }

  blobUrl(path, line) {
    const enc = path.split('/').map(encodeURIComponent).join('/');
    return `https://github.com/${this.owner}/${this.repo}/blob/${this.sha}/${enc}${line ? `#L${line}` : ''}`;
  }
}
