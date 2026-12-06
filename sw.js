// Service worker: guarda la aplicación para que funcione sin conexión.
// Las consultas a GitHub y OSV siempre van a la red (los datos deben ser actuales).
const CACHE = 'reposhield-v34';
const SHELL = [
  './', 'index.html', 'manifest.webmanifest', 'css/styles.css',
  'js/app.js', 'js/theme.js', 'js/worker.js', 'js/engine.js', 'js/scanner.js', 'js/rules.js',
  'js/owasp.js', 'js/github.js', 'js/local.js', 'js/deps.js', 'js/charts.js', 'js/suppress.js', 'js/explain.js', 'js/i18n.js', 'js/sarif.js', 'js/history.js',
  'js/en/rules.js', 'js/en/explain.js', 'js/en/owasp.js',
  'wasm/engine.wasm', 'icons/icon.svg', 'icons/icon-192.png', 'icons/icon-512.png',
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;
  // Red primero (para recibir actualizaciones), caché si no hay conexión.
  e.respondWith(
    fetch(e.request)
      .then((res) => {
        if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); }
        return res;
      })
      // index.html solo para abrir la página: dárselo a un script o a una hoja de estilos rompe la app entera
      .catch(() => caches.match(e.request, { ignoreSearch: true }).then((r) => r || (e.request.mode === 'navigate' ? caches.match('index.html') : Response.error()))),
  );
});
