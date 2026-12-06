// App de escritorio de RepoShield: la misma interfaz web en una ventana, más el análisis de carpetas locales.
//
// Como en spaceout, la ventana muestra la app y un proceso local le da acceso al disco. Aquí no hay
// servidor ni puerto abierto: el protocolo app://reposhield sirve los archivos de la app y app://folder/<clave>/
// solo las carpetas que el usuario ha elegido en el diálogo (cada una con una clave al azar).
// Las carpetas van en otro origen a propósito: su contenido no es de fiar, y así la CSP ('self') nunca
// deja ejecutarlo como script; la app solo puede leerlo como datos (connect-src + CORS).
const { app, BrowserWindow, dialog, ipcMain, protocol, session, shell } = require('electron');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { inside, listFolder } = require('./folder');
const { openHistory } = require('./history');

const APP_DIR = path.resolve(__dirname, '..');
const ORIGIN = 'app://reposhield';
const FOLDER_ORIGIN = 'app://folder';
const MIME = {
  '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
  '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json',
};
// Más estricta que la de index.html: solo GitHub y OSV.dev, sin «https:» para el modo web (que aquí no
// se ofrece). Así, aunque se colara un script, no podría enviar fuera el contenido de una carpeta.
// Va en la cabecera de cada respuesta porque el worker no hereda la CSP de la página.
const CSP = ["default-src 'self'", "script-src 'self' 'wasm-unsafe-eval'", "style-src 'self' 'unsafe-inline'", "img-src 'self' data:",
  `connect-src 'self' ${FOLDER_ORIGIN} https://api.github.com https://raw.githubusercontent.com https://api.osv.dev`, "worker-src 'self'",
  "manifest-src 'self'", "base-uri 'none'", "form-action 'self'", "object-src 'none'", "frame-src 'none'"].join('; ');

const folders = new Map(); // clave → ruta real de una carpeta elegida por el usuario

protocol.registerSchemesAsPrivileged([
  { scheme: 'app', privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true } },
]);

const notFound = (headers) => new Response('No encontrado', { status: 404, headers });

async function handle(request) {
  const url = new URL(request.url);
  let parts;
  try { parts = url.pathname.split('/').slice(1).map(decodeURIComponent); } catch { return notFound(); } // %zz…

  if (url.host === 'folder') {
    // Con CORS también en los 404, para que la app vea «no existe» y no un error de red
    const headers = { 'access-control-allow-origin': ORIGIN, 'x-content-type-options': 'nosniff' };
    const root = folders.get(parts[0]);
    if (!root) return notFound(headers);
    const rel = parts.slice(1).join('/');
    if (!rel) return Response.json(await listFolder(root), { headers });
    const file = await inside(root, rel);
    if (!file) return notFound(headers);
    try {
      return new Response(await fs.readFile(file), { headers: { ...headers, 'content-type': 'text/plain; charset=utf-8' } });
    } catch {
      return notFound(headers);
    }
  }
  if (url.host !== 'reposhield') return notFound();

  // Archivos de la app; nada oculto (.git, .venv…) ni fuera de su carpeta. Sin realpath: dentro del
  // paquete .asar no hay enlaces simbólicos y basta con normalizar la ruta.
  if (parts.some((p) => p.startsWith('.'))) return notFound();
  const file = path.resolve(APP_DIR, parts.join('/') || 'index.html');
  if (!file.startsWith(APP_DIR + path.sep)) return notFound();
  try {
    return new Response(await fs.readFile(file), {
      headers: { 'content-type': MIME[path.extname(file)] || 'application/octet-stream', 'content-security-policy': CSP },
    });
  } catch {
    return notFound();
  }
}

ipcMain.handle('pick-folder', async (e, defaultPath, lang) => {
  if (!e.senderFrame?.url.startsWith(ORIGIN + '/')) return null; // solo nuestra propia página
  const win = BrowserWindow.fromWebContents(e.sender);
  const res = await dialog.showOpenDialog(win, {
    title: lang === 'en' ? 'Choose the project folder' : 'Elige la carpeta del proyecto',
    properties: ['openDirectory'],
    defaultPath: typeof defaultPath === 'string' ? defaultPath : undefined,
  });
  if (res.canceled || !res.filePaths[0]) return null;
  const real = await fs.realpath(res.filePaths[0]);
  const token = crypto.randomBytes(16).toString('hex');
  folders.set(token, real);
  return { base: `${FOLDER_ORIGIN}/${token}/`, name: path.basename(real), path: real };
});

// El HTML de una web que el usuario ha escrito, para revisarla y buscar su repositorio. Lo lee el proceso
// principal porque la CSP de la ventana no deja conectar con otras webs; la página solo recibe texto.
const MAX_HTML = 5 * 1024 * 1024;
ipcMain.handle('read-site', async (e, url) => {
  if (!e.senderFrame?.url.startsWith(ORIGIN + '/')) return null; // solo nuestra propia página
  if (typeof url !== 'string' || !/^https?:\/\//i.test(url)) return null;
  try {
    const r = await fetch(url, { redirect: 'follow', credentials: 'omit', signal: AbortSignal.timeout(15000) });
    const finalUrl = /^https?:\/\//i.test(r.url) ? r.url : url;
    if (!r.ok || !/html|text\/plain/i.test(r.headers.get('content-type') || 'text/html')) return { finalUrl, html: null };
    const html = await r.text();
    return { finalUrl, html: html.length > MAX_HTML ? html.slice(0, MAX_HTML) : html };
  } catch {
    return { finalUrl: url, html: null };
  }
});

// Dónde está el comprobador para el asistente de IA del editor (tools/check.mjs y tools/mcp.mjs). En la app
// instalada va fuera del .asar (asarUnpack en package.json) para que cualquier node pueda ejecutarlo.
ipcMain.handle('checker-paths', (e) => {
  if (!e.senderFrame?.url.startsWith(ORIGIN + '/')) return null;
  const dir = app.isPackaged ? path.join(process.resourcesPath, 'app.asar.unpacked', 'tools') : path.join(APP_DIR, 'tools');
  return { check: path.join(dir, 'check.mjs'), mcp: path.join(dir, 'mcp.mjs') };
});

// Historial de análisis en SQLite, en la carpeta de datos de la app. Se abre al primer uso.
let history = null;
const HISTORY_OPS = new Set(['add', 'list', 'get', 'remove', 'clear']);
ipcMain.handle('history', (e, op, ...args) => {
  if (!e.senderFrame?.url.startsWith(ORIGIN + '/') || !HISTORY_OPS.has(op)) return null;
  history ||= openHistory(path.join(app.getPath('userData'), 'history.sqlite'));
  return history[op](...args.slice(0, 2));
});
app.on('will-quit', () => history?.close());

function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 860,
    minWidth: 720,
    minHeight: 560,
    title: 'RepoShield',
    icon: path.join(APP_DIR, 'icons', 'icon-512.png'),
    autoHideMenuBar: true,
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, nodeIntegration: false },
  });
  // Los enlaces (GitHub, OWASP, CWE…) se abren en el navegador; la ventana no sale de la app
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => {
    if (!url.startsWith(ORIGIN + '/')) {
      e.preventDefault();
      if (/^https:\/\//.test(url)) shell.openExternal(url);
    }
  });
  win.loadURL(`${ORIGIN}/index.html`);
}

app.whenReady().then(() => {
  protocol.handle('app', handle);
  // La app no necesita cámara, micrófono, ubicación, notificaciones…: se deniega todo sin preguntar
  session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => callback(false));
  session.defaultSession.setPermissionCheckHandler(() => false);
  createWindow();
  app.on('activate', () => { if (!BrowserWindow.getAllWindows().length) createWindow(); });
});
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
