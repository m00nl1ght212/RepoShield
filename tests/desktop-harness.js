// Pruebas de seguridad de la app de escritorio, dentro de Electron. Lo lanza tests/run_desktop_tests.py,
// que prepara las carpetas de prueba y lee los resultados. Carga el electron/main.js real; solo se
// sustituyen el diálogo de carpetas (no se puede pulsar) y la apertura del navegador (no debe abrirse).
const fs = require('node:fs');
const path = require('node:path');
const { app, dialog, shell, session, BrowserWindow } = require('electron');
app.commandLine.appendSwitch('lang', 'es-ES'); // las comprobaciones leen los textos en español

const fx = JSON.parse(process.env.RS_FIXTURES);
let pick = fx.gitRepo;
dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [pick] });
const opened = [];
shell.openExternal = async (url) => { opened.push(url); };

require(fx.main);

const results = [];
const check = (name, ok, detail = '') => results.push({ name, ok: !!ok, detail: typeof detail === 'string' ? detail : JSON.stringify(detail) });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const marker = () => (fs.existsSync(fx.marker) ? fs.readFileSync(fx.marker, 'utf8').trim() : '');

let started = false;
app.on('browser-window-created', (_, win) => {
  if (started) return; // la ventana ajena que abre la prueba de IPC
  started = true;
  win.webContents.once('did-finish-load', () => run(win)
    .catch((e) => check('arnés', false, e.stack))
    .finally(() => { fs.writeFileSync(fx.out, JSON.stringify(results)); app.exit(0); }));
});

async function run(win) {
  const js = (code) => win.webContents.executeJavaScript(code);
  // Peticiones como las haría la app, pero sin CORS ni CSP: así se prueba el manejador del protocolo
  const get = async (url) => {
    try {
      const r = await session.defaultSession.fetch(url);
      return { status: r.status, csp: r.headers.get('content-security-policy') || '', text: await r.text() };
    } catch (e) {
      return { status: `error ${e.message}`, csp: '', text: '' };
    }
  };
  const entries = async (base) => { const r = await get(base); return r.status === 200 ? JSON.parse(r.text).files : []; };
  const listing = async (base) => (await entries(base)).map((f) => f.path);

  // ── Análisis completo desde la interfaz, del repo malicioso ──
  const report = await js(`(async () => {
    document.querySelector('#folder-btn').click();
    for (let i = 0; i < 600; i++) {
      if (!document.querySelector('#view-report').hidden) return { head: document.querySelector('.report-head').innerText.replace(/\\s+/g, ' '), findings: document.querySelector('#findings').innerText };
      if (!document.querySelector('#view-error').hidden) return { error: document.querySelector('#error-title').innerText };
      await new Promise((r) => setTimeout(r, 100));
    }
    return { error: 'sin respuesta en 60 s' };
  })()`);
  check('análisis: termina con un informe de la carpeta', report.head?.includes('Carpeta local'), report.error || report.head);
  check('análisis: encuentra el eval() de app.js', report.findings?.includes('vía eval()'), report.findings?.slice(0, 300));
  check('git: no ejecuta los programas que pide el .git/config del repo', marker() === '', `se ejecutó: ${marker()}`);

  // ── Qué se lista ──
  const repo = await js('window.reposhieldDesktop.pickFolder()');
  check('carpeta: se sirve desde un origen aparte', repo?.base?.startsWith('app://folder/'), repo);
  const files = await listing(repo.base);
  check('git: lista lo que se subiría, también lo no confirmado', files.includes('app.js') && files.includes('nuevo.js'), files);
  check('git: respeta .gitignore', !files.includes('.env'), files);
  const untracked = (await entries(repo.base)).filter((f) => f.untracked).map((f) => f.path).sort();
  check('git: marca lo que aún no está en ningún commit', JSON.stringify(untracked) === JSON.stringify(['nuevo.js', 'probe.js']), untracked);
  check('git: tras listar sigue sin ejecutar nada', marker() === '', `se ejecutó: ${marker()}`);

  pick = fx.plainDir;
  const plain = await js('window.reposhieldDesktop.pickFolder()');
  const plainFiles = await listing(plain.base);
  check('sin git: lista el código', plainFiles.includes('src/main.py'), plainFiles);
  check('sin git: no entra en node_modules', !plainFiles.some((p) => p.startsWith('node_modules/')), plainFiles);
  check('sin git: no sigue enlaces simbólicos', !plainFiles.includes('fuera.txt'), plainFiles);
  check('sin git: no marca nada como «sin commit» (no se sabe)', !(await entries(plain.base)).some((f) => f.untracked));

  // ── Nada fuera de la carpeta elegida ──
  const outside = [
    ['../ codificado', `${repo.base}%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd`],
    ['..%2F', `${repo.base}..%2F..%2F..%2F..%2Fetc%2Fpasswd`],
    ['enlace simbólico hacia fuera', `${plain.base}fuera.txt`],
    ['clave inventada', 'app://folder/0123456789abcdef/'],
    ['../ sin codificar', 'app://folder/x/../../etc/passwd'],
    ['URL mal formada', `${repo.base}%zz`],
    ['otro host', 'app://otro/index.html'],
  ];
  for (const [label, url] of outside) {
    const r = await get(url);
    check(`carpeta: ${label} → 404`, r.status === 404, `${url} → ${r.status}`);
  }
  check('carpeta: un archivo que existe sí se sirve', (await get(`${repo.base}app.js`)).status === 200);

  // ── Archivos de la app ──
  const index = await get('app://reposhield/index.html');
  check('app: index.html lleva la CSP estricta', index.csp.includes("connect-src 'self' app://folder https://api.github.com") && !/\shttps:[;\s]/.test(index.csp + ' '), index.csp);
  check('app: el worker lleva la CSP (no hereda la de la página)', (await get('app://reposhield/js/worker.js')).csp.includes('connect-src'));
  for (const p of ['.git/config', '.gitignore', '%zz', '..%2F..%2Fetc%2Fpasswd']) {
    const r = await get(`app://reposhield/${p}`);
    check(`app: /${p} → 404`, r.status === 404, `${p} → ${r.status}`);
  }

  // ── Aislamiento de la página ──
  check('página: no puede leer la carpeta (solo el worker)', await js(`fetch('${repo.base}').then(() => false, () => true)`));
  check('página: un .js de la carpeta no se ejecuta como script', await js(`new Promise((res) => {
    const s = document.createElement('script'); s.src = '${repo.base}probe.js';
    s.onload = s.onerror = () => res(window.__probe !== 1); document.head.append(s); })`));
  check('página: no puede conectar con otras webs', await js("fetch('https://example.com', { mode: 'no-cors' }).then(() => false, () => true)"));
  check('página: sin acceso a Node', await js("typeof require === 'undefined' && typeof process === 'undefined'"));

  // ── Permisos ──
  check('permisos: notificaciones denegadas', (await js('Notification.requestPermission()')) === 'denied');
  check('permisos: micrófono denegado', (await js("navigator.mediaDevices.getUserMedia({ audio: true }).then(() => 'concedido', (e) => e.name)")) === 'NotAllowedError');

  // ── Navegación ──
  await js("window.open('https://example.com/ventana')");
  await js("location.href = 'https://example.com/navegar'");
  await wait(300);
  check('navegación: window.open va al navegador, no a una ventana nueva', opened.includes('https://example.com/ventana') && BrowserWindow.getAllWindows().length === 1, opened);
  check('navegación: la ventana no sale de la app', win.webContents.getURL().startsWith('app://reposhield/') && opened.includes('https://example.com/navegar'), win.webContents.getURL());
  // Abrir otros esquemas (smb:, file:, protocolos de otras apps…) con el sistema es una vía clásica de ataque en Electron
  await js("for (const u of ['smb://atacante/recurso', 'http://example.com/sin-cifrar', 'vscode://archivo', 'file:///etc/passwd']) window.open(u)");
  await js("location.href = 'smb://atacante/navegar'");
  await wait(300);
  check('navegación: solo se abren enlaces https', opened.every((u) => u.startsWith('https://')), opened);

  // ── IPC: una página que no es la nuestra no puede pedir carpetas ──
  const other = new BrowserWindow({ show: false, webPreferences: { preload: path.join(path.dirname(fx.main), 'preload.js'), sandbox: true, contextIsolation: true } });
  await other.loadURL('data:text/html,<p>ajena</p>');
  const foreign = await other.webContents.executeJavaScript('window.reposhieldDesktop.pickFolder()');
  check('ipc: una página ajena no recibe carpetas', foreign === null, foreign);
  const foreignSite = await other.webContents.executeJavaScript("window.reposhieldDesktop.readSite('https://example.com')");
  check('ipc: una página ajena no lee webs', foreignSite === null, foreignSite);
  const foreignHist = await other.webContents.executeJavaScript('window.reposhieldDesktop.history.list()');
  check('ipc: una página ajena no lee el historial', foreignHist === null, foreignHist);
  other.destroy();

  // ── Webs publicadas: la app lee la página (solo http/https) y la analiza ──
  const badScheme = await js("window.reposhieldDesktop.readSite('file:///etc/hosts')");
  check('web: solo lee direcciones http(s)', badScheme === null, badScheme);
  const webError = await js(`(async () => {
    location.hash = '#/'; await new Promise((r) => setTimeout(r, 200));
    document.querySelector('#repo-input').value = 'https://example.com';
    document.querySelector('#scan-form').requestSubmit();
    await new Promise((r) => setTimeout(r, 300));
    return document.querySelector('#view-error').hidden ? '' : document.querySelector('#error-title').innerText;
  })()`);
  check('web: el escritorio ya no rechaza las webs', !webError.includes('carpetas y repositorios de GitHub'), webError);
  const paths = await js('window.reposhieldDesktop.checkerPaths()');
  check('prompt: la app dice dónde está el comprobador', paths && fs.existsSync(paths.check) && fs.existsSync(paths.mcp), JSON.stringify(paths));
  check('web: el diagrama muestra la carpeta', await js("!document.querySelector('#flow-folder').hidden"), 'oculta');

  // ── Historial en SQLite: los análisis de carpeta de arriba ya están guardados ──
  const hist = await js(`(async () => {
    const h = window.reposhieldDesktop.history;
    const list = await h.list();
    const last = list[list.length - 1];
    const full = last && await h.get(last.id);
    const bad = [await h.get(-1), await h.get('1 OR 1=1'), await h.add({ target: 'x' }, 'no es json').catch(() => 'rechazado')];
    const big = await h.add({ target: 'x' }, JSON.stringify({ pad: 'x'.repeat(21 * 1024 * 1024) }));
    await h.remove(last.id);
    const after = (await h.list()).length;
    return { n: list.length, target: last && last.target, sameReport: !!full && full.meta.target === last.target && Array.isArray(full.findings), keys: Array.isArray(last?.keys), bad, big, after };
  })()`);
  check('historial: cada análisis se guarda en SQLite', hist.n >= 1 && hist.sameReport && hist.keys, hist);
  check('historial: rechaza ids y datos que no valen', hist.bad[0] === null && hist.bad[1] === null && hist.bad[2] === 'rechazado' && hist.big === null, hist);
  check('historial: se puede borrar un análisis', hist.after === hist.n - 1, hist);
  check('historial: el archivo está en la carpeta de datos de la app', fs.existsSync(path.join(app.getPath('userData'), 'history.sqlite')), app.getPath('userData'));
}
