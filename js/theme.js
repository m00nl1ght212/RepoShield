// Tema claro/oscuro. Se carga en <head> (sin defer) para evitar el destello claro.
// Sin preferencia guardada sigue al sistema; el botón fija claro u oscuro.
(() => {
  const KEY = 'reposhield-theme';
  const root = document.documentElement;
  const sysDark = matchMedia('(prefers-color-scheme: dark)');
  const saved = () => { try { return localStorage.getItem(KEY); } catch { return null; } };
  const isDark = () => (root.dataset.theme || (sysDark.matches ? 'dark' : 'light')) === 'dark';

  const s = saved();
  if (s === 'dark' || s === 'light') root.dataset.theme = s;

  function sync() {
    const btn = document.getElementById('theme-btn');
    if (!btn) return;
    const dark = isDark();
    btn.setAttribute('aria-pressed', String(dark));
    const en = root.lang === 'en'; // lo fija app.js según el idioma elegido
    const label = dark ? (en ? 'Switch to light theme' : 'Cambiar a tema claro') : (en ? 'Switch to dark theme' : 'Cambiar a tema oscuro');
    btn.title = label;
    btn.setAttribute('aria-label', label);
    btn.querySelector('use').setAttribute('href', dark ? '#i-sun' : '#i-moon');
  }

  document.addEventListener('DOMContentLoaded', () => {
    sync();
    document.getElementById('theme-btn')?.addEventListener('click', () => {
      const next = isDark() ? 'light' : 'dark';
      root.dataset.theme = next;
      try { localStorage.setItem(KEY, next); } catch {} // reposhield-ignore exc-empty-catch -- sin almacenamiento el tema solo no se recuerda
      sync();
    });
  });
  sysDark.addEventListener('change', sync);
})();
