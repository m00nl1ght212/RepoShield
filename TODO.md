# Pendiente

## Publicar la app de escritorio

La web ya avisa de que la app de escritorio puede más (carpetas locales, cualquier web, historial en SQLite), pero todavía no hay una versión que descargar, así que el aviso no enlaza a ningún sitio. Para prepararla:

1. Elegir dónde se publica (por ejemplo, las *releases* del repositorio en GitHub) y poner ese enlace en el aviso de la portada (`#desktop-note` en `index.html`) y en el error de las webs que el navegador no deja leer (el `ScanError` de `readSite` en `js/worker.js`).
2. Empaquetar para cada sistema: `npm run dist` hace el AppImage de Linux; faltan los objetivos de macOS (`dmg`) y Windows (`nsis`) en la sección `build` de `package.json`.
3. Firmar. Sin firma, macOS avisa la primera vez (clic derecho y Abrir) y Windows enseña SmartScreen. En macOS hace falta una cuenta de desarrollador de Apple y notarizar la app; mientras tanto, la firma sin certificado (`codesign --force --deep --sign -`) sirve para probarla, como explica el README.
4. Comprobar el paquete con `python3 -I tests/run_desktop_tests.py` y abriéndolo en una máquina limpia de cada sistema.
5. Decidir cómo se actualiza: por ahora hay que volver a descargarla. `electron-updater` podría hacerlo solo, pero entonces la CSP tendría que dejar conectar con el sitio de las *releases*.
