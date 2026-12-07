# RepoShield

Revisa la seguridad de un proyecto siguiendo el **OWASP Top 10 (2025)**, el **OWASP API Security Top 10 (2023)** y el **OWASP Mobile Top 10 (2024)** y explica cada problema en lenguaje sencillo, con los pasos para solucionarlo. Hay dos formas de usarlo:

- **Web (PWA)**: analiza un repositorio de GitHub, o de forma limitada una web publicada, desde el navegador. Pruébala en **https://m00nl1ght212.github.io/RepoShield/**, sin instalar nada.
- **App de escritorio (Electron)**: lo mismo y, además, una **carpeta de tu equipo**, para revisar tu directorio de trabajo antes de subirlo. Ver [App de escritorio](#app-de-escritorio-carpetas-locales).

No hay backend: el análisis se hace en tu equipo y el código no se envía a ningún sitio (en la web se descarga de GitHub; en el escritorio se lee del disco). Solo los nombres y versiones de las librerías se consultan en [OSV.dev](https://osv.dev), y se puede desactivar en *Opciones avanzadas*, por ejemplo si son paquetes privados.

## Uso

```bash
./reposhield.sh                      # levanta la app en http://127.0.0.1:8000 y abre el navegador
./reposhield.sh serve -p 9000 --no-open
./reposhield.sh check                # verifica que todo se sirve bien (solo necesita python3 y curl)
./reposhield.sh test                 # check + pruebas de reglas, interfaz y PDF en Chromium (crea .venv la primera vez)
                                     # y de seguridad de la app de escritorio, si se hizo npm install
./reposhield.sh scan usuario/repo    # analiza un repo real desde la terminal y muestra el resumen
./reposhield.sh scan usuario/repo --tipo web,api   # indicando el tipo de proyecto (web, api, movil o todo)
```

(Alternativa sin script: `python3 -m http.server 8000`.)

Hace falta servirla por HTTP (no vale `file://`) para el service worker y los módulos. Para publicarla sirve cualquier hosting estático (GitHub Pages, Netlify, Cloudflare Pages…).

Escribe la URL del repo (`https://github.com/usuario/proyecto`, `usuario/proyecto`, una rama `…/tree/rama/carpeta` o una web `usuario.github.io/proyecto`) comprueba el tipo de proyecto (**Web**, **API**, **Móvil** o **Todo**) y pulsa **Analizar**. Por defecto se analizan los tres tipos; al escribir la URL de un repo de GitHub, la app marca solo los que deduce de sus archivos (1 consulta a la API) y, si no puede, deja los tres. Si cambias alguna casilla, se respeta tu elección.

También puedes escribir la dirección de una web. RepoShield revisa la página publicada y busca su repositorio de GitHub: si la web está en GitHub Pages, o enlaza a un repositorio que la indica como su web (o enlaza a uno solo), analiza también todo su código, y el informe dice de dónde lo sacó. Si no lo encuentra, el análisis se queda en la página (análisis limitado). En el navegador muchas webs no dejan que otra las lea (CORS); la app de escritorio sí puede leerlas.

**Tipo de proyecto**: solo se buscan los problemas propios de los tipos marcados, más los comunes a cualquier proyecto (secretos, inyección, criptografía, configuración, librerías, Docker, CI). Las reglas de móvil (`mob-*`: AndroidManifest, Info.plist, WebView, almacenamiento del móvil…) solo se aplican si marcas Móvil; las de API (`api-*`: asignación masiva, BOLA, GraphQL…) si marcas API; y las de navegador (`xss-*`, SRI, CSRF) si marcas Web. El informe se clasifica con la lista OWASP de cada tipo marcado. Si los archivos del repo indican otro tipo (p. ej. hay una app Android y no marcaste Móvil), el informe lo avisa. Desde la terminal: `./reposhield.sh scan usuario/repo --tipo web,api` (sin `--tipo` se detecta por los archivos), y en la web `?repo=usuario/repo&tipo=movil`.

- **Repos privados / límite de GitHub**: sin token, GitHub permite 60 consultas por hora y cada análisis usa unas 3. Puedes añadir un token de solo lectura en *Opciones avanzadas*: se guarda solo en la pestaña (`sessionStorage`) y solo se envía a `api.github.com`.
- **URL de una web cualquiera** (solo en la web): el análisis es limitado (HTTPS, contenido mixto, scripts sin SRI, librerías de CDN vulnerables) y muchas webs lo bloquean por CORS. Lo útil de verdad es analizar el repositorio.

### App de escritorio (carpetas locales)

```bash
npm install      # la primera vez (Electron)
npm start        # abre RepoShield en su propia ventana
npm run dist     # empaqueta un AppImage en dist/
```

Hace falta [Node.js](https://nodejs.org). Es la misma app en una ventana de Electron, con un botón más: **O analiza una carpeta de tu equipo**, para revisar tu directorio de trabajo sin subirlo a GitHub.

- **Qué se lee**: si la carpeta es un repositorio git, los archivos que git subiría (respeta `.gitignore` e incluye lo que aún no has confirmado); si no, todos menos `node_modules`, `.git` y entornos virtuales. El informe indica en cuál de los dos casos estás.
- **Sin commit todavía**: si un secreto, un `.env` o una clave privada está en un archivo que aún no está en ningún commit, el hallazgo lo marca y sus pasos cambian: basta con quitarlo (o añadirlo a `.gitignore`) antes de hacer commit, sin limpiar el historial. Los que ya están en un commit mantienen los pasos de siempre (revocar la clave y borrarla del historial).
- **Volver a analizar** relee la carpeta, así que sirve para comprobar un arreglo al momento.
- **Qué sale del equipo**: los nombres y versiones de las librerías, hacia OSV.dev (desactivable). Los repositorios de GitHub se analizan igual que en la web.
- **Webs publicadas**: la app lee la página ella misma (la ventana no puede conectar con otras webs) y la analiza como en la web, así que funciona también con las webs que el navegador no deja leer.

#### Web o app de escritorio: qué cambia

Las dos se ven y se usan igual. Lo que cambia es lo que cada una puede alcanzar y dónde guarda las cosas:

| | Web (PWA) | App de escritorio |
|---|---|---|
| Carpetas de tu equipo | No | Sí: los archivos que git subiría, también los cambios sin confirmar |
| Webs publicadas | Solo las que dejan que el navegador las lea (GitHub Pages sí; la mayoría no), y si no, un error claro | Cualquier web, porque la lee la propia app |
| Historial | En IndexedDB de ese navegador: se borra si borras los datos del sitio | En un archivo SQLite de la carpeta de datos de la app, que no depende del navegador |
| Prompt «Arréglalo con tu IA» | Apunta a una ruta de ejemplo y explica cómo clonar RepoShield para tener el comprobador | Trae las rutas reales del comprobador y del servidor MCP que van dentro de la app |
| Con qué puede conectar | Con cualquier web https, para poder leer webs | Solo con GitHub y OSV.dev |
| Actualizaciones | Siempre la última versión al recargar | Hay que volver a empaquetarla e instalarla |

En las dos, el token de GitHub se guarda solo en la pestaña o ventana abierta. La web avisa de la app de escritorio en el desplegable de la portada y cuando una web no se deja leer.

![Las protecciones de la app de escritorio](docs/diagrams/desktop-security.svg)

**Cómo está hecho** (`electron/main.js`): la ventana muestra la interfaz web y un proceso local le da acceso al disco, pero sin servidor ni puerto abierto.

- El protocolo `app://reposhield` sirve los archivos de la app, y `app://folder/<clave>/` solo las carpetas elegidas en el diálogo, cada una con una clave al azar. Las carpetas van en otro origen para que su contenido nunca se pueda ejecutar como script; solo el worker del análisis puede leerlas.
- La CSP solo deja conectar con GitHub y OSV.dev, y se deniegan todos los permisos del navegador (cámara, micrófono, ubicación…).
- Una carpeta puede venir de un desconocido: git se ejecuta solo con `ls-files` y `rev-parse` y con `core.fsmonitor` desactivado, para que su `.git/config` no pueda hacer que git ejecute programas.
- Las webs las lee el proceso principal (`read-site`): solo direcciones `http` y `https`, solo para la propia ventana, y a la página solo le llega el texto.
- Los enlaces se abren en el navegador, y solo los `https`.
- `npm run dist` activa los *fuses* de Electron (sin `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS` ni `--inspect`, y con el paquete `.asar` verificado). El AppImage no está firmado.

Estas protecciones tienen pruebas en `tests/run_desktop_tests.py` (ver [Desarrollo](#desarrollo)).

Para probarla en un Mac, empaquétala como app y fírmala sin certificado. Sin esa firma macOS la cierra nada más abrirla, porque los *fuses* cambian el ejecutable de Electron y su firma original deja de valer:

```bash
npx electron-builder --mac dir
codesign --force --deep --sign - dist/mac-arm64/RepoShield.app
open dist/mac-arm64/RepoShield.app
```

### Arréglalo con tu IA: el comprobador y el servidor MCP

![El ciclo: informe, prompt, el asistente arregla y comprueba, y se vuelve a analizar](docs/diagrams/ai-fix-loop.svg)

En el informe, el botón **Arréglalo con tu IA** copia (y muestra) un prompt para el asistente de IA del editor: la lista de problemas, de los más graves a los menos, con por qué importan y cómo arreglarlos, unas reglas para hacerlo bien y cómo comprobar cada arreglo sin pasar por el navegador. En la app de escritorio el prompt lleva la ruta real del comprobador; en la web, `<RepoShield>` (la carpeta de RepoShield) y, si está en GitHub Pages, cómo clonarla.

El comprobador es el mismo análisis en Node (hace falta Node 18 o posterior), y el asistente lo ejecuta en la carpeta del proyecto después de cada cambio:

```bash
node tools/check.mjs .                       # la carpeta actual (también vale usuario/repo o la URL de una web)
node tools/check.mjs . --types web,api       # las mismas reglas que el informe
node tools/check.mjs . --json                # el informe completo en JSON
```

Sale con 1 mientras quede algún problema crítico o alto, con 0 si no, y con 2 si el análisis falla, así que el asistente sabe cuándo ha terminado. Para los editores que admiten MCP, `tools/mcp.mjs` ofrece lo mismo como herramienta (`reposhield_check`), sin dependencias:

```json
{ "mcpServers": { "reposhield": { "command": "node", "args": ["/ruta/a/RepoShield/tools/mcp.mjs", "--lang", "es"] } } }
```

En la app empaquetada los dos están fuera del `.asar` (`asarUnpack` en `package.json`), para que cualquier `node` pueda ejecutarlos. No hay una API HTTP a propósito: la app de escritorio no abre ningún puerto, y el comprobador funciona aunque la app esté cerrada. Sus pruebas están en `tests/check.test.mjs` (`node --test tests/check.test.mjs`).

### Skill para Claude Code

La skill `skills/reposhield` le enseña a Claude a usar el comprobador por su cuenta: basta con pedirle «revisa la seguridad de este proyecto» o «arregla lo que encuentre RepoShield». Analiza el proyecto, corrige los problemas de uno en uno, de los más graves a los menos, vuelve a comprobar después de cada arreglo y termina con un resumen de lo que ha cambiado y de lo que tienes que hacer a mano. Para instalarla:

```bash
git clone --depth 1 https://github.com/m00nl1ght212/RepoShield ~/.reposhield
mkdir -p ~/.claude/skills && ln -s ~/.reposhield/skills/reposhield ~/.claude/skills/reposhield
```

Para actualizarla, `git -C ~/.reposhield pull --ff-only`. Su lanzador (`scripts/check.mjs`) busca el comprobador en `REPOSHIELD_HOME`, en la copia de RepoShield que contiene la skill y en `~/.reposhield`, así que también sirve si ya tienes RepoShield clonado con git en otra carpeta: enlaza su `skills/reposhield`. La app de escritorio no incluye la skill.



### Historial y evolución

Cada análisis que termina se guarda entero en tu propio equipo, nunca en un servidor. En la web va en IndexedDB del navegador y en la app de escritorio en un archivo SQLite (`history.sqlite`, en la carpeta de datos de la app, con el `node:sqlite` que ya trae Electron). El enlace «Historial» del menú solo aparece cuando hay algo guardado, y el botón «Evolución» del informe solo cuando ese proyecto tiene análisis anteriores. La vista enseña la puntuación en el tiempo y una fila por análisis con la diferencia de nota y cuántos problemas se arreglaron o aparecieron desde el anterior (se comparan por regla y archivo, así que mover una línea no cuenta como cambio). Cada informe guardado se puede abrir o borrar, y de cada proyecto se guardan los 30 últimos. La lista corta de la portada (`rs-history` en localStorage) sigue igual, y más adelante se podría leer de este mismo historial.

### Exportar el informe

El informe se puede descargar en cuatro formatos. **Markdown** es el más completo para compartir: lleva el resumen, «Qué hacer ahora», cada problema con tu código (los secretos van enmascarados), dos diagramas en Mermaid que GitHub y la mayoría de editores dibujan solos (las gravedades y, si escribiste una web, de qué repositorio salió) y, al final, el prompt para el asistente de IA. **PDF** es para quien no lee código: la nota, la tabla de problemas partida en los mismos pasos, el detalle y un anexo con lo que significa cada gravedad y cada categoría.

**SARIF** es el formato estándar de hallazgos de seguridad. Si un flujo de GitHub Actions lo sube con `github/codeql-action/upload-sarif`, cada hallazgo aparece en la pestaña Security del repositorio y como comentario en los pull requests. El comprobador también lo genera, así que se puede analizar en cada push sin navegador:

```yaml
- run: node RepoShield/tools/check.mjs . --sarif > reposhield.sarif || true
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: reposhield.sarif }
```

**JSON** es el informe completo tal como lo guarda la app, con `schemaVersion` (ahora 1) para que otras herramientas sepan qué esperar: `meta` (qué se analizó y cómo), `summary` (nota, gravedades, categorías), `findings` (cada hallazgo con `rule`, `sev`, `cat`, `title`, `file`, `line`, `fix` y, si tiene línea, `snippet`), `suppressed` (los ignorados, con su motivo) y `aside` (los de pruebas y documentación). El número sube cuando alguno de estos campos cambie de forma que otra herramienta lo note.

## Qué revisa

| Área | Cómo |
|---|---|
| Código y configuración | ~110 reglas para JS/TS, Python, PHP, Java/Kotlin, Go, Ruby, C#, Swift, Dart, Dockerfile, GitHub Actions, Terraform, nginx, `AndroidManifest.xml`, `Info.plist`, `.env`… (`js/rules.js`) |
| Secretos | Patrones de claves conocidas (AWS, GitHub, Stripe, IA…) más detección de valores aleatorios (**entropía**) asignados a claves |
| Archivos que no deberían estar | `.env`, claves privadas, credenciales, copias de bases de datos |
| Proyecto | SECURITY.md, Dependabot/Renovate, lockfiles, contenedor como root, helmet, límite de intentos de login |
| Librerías | npm (lock/yarn/package.json), PyPI (requirements, Pipfile.lock, poetry.lock), Packagist, Go, RubyGems, crates.io, **Maven/Gradle** (pom.xml, build.gradle, gradle.lockfile, libs.versions.toml), **NuGet** (.csproj, packages.config, packages.lock.json, Directory.Packages.props), **Pub** (pubspec.lock) y **Swift** (Package.resolved), comparadas con OSV.dev |

**Idiomas:** español e inglés. Por defecto se usa el del navegador, y el botón ES/EN de la barra superior lo cambia (se recuerda). El informe se genera en el idioma elegido; si se cambia con un informe abierto, se vuelve a analizar. Los textos en inglés están en `js/en/` (reglas, explicaciones y listas OWASP, con las mismas claves) y los de la interfaz en `t('español', 'English')` (`js/i18n.js`); las pruebas fallan si a una regla le falta su versión en inglés.

El título de cada hallazgo usa el nombre reconocido de la vulnerabilidad y su contexto (por ejemplo, «Inyección SQL en una consulta concatenada»), con su referencia CWE debajo, y **qué se ha encontrado** empieza explicando ese término en una frase (`DEFINE` en `js/explain.js`). Cada hallazgo muestra a la vista, en este orden: la gravedad y su categoría OWASP según el tipo de proyecto, **lo primero** que conviene hacer, **qué se ha encontrado**, **dónde está** (el fragmento de código, con los secretos enmascarados, y un enlace a la línea en GitHub), **qué podría pasar** y los pasos para corregirlo. Plegado en **Saber más**: **cómo lo aprovecharía un atacante** (paso a paso), un **ejemplo de código inseguro y seguro** en el lenguaje del archivo afectado y referencias (CWE y guías de OWASP). Las explicaciones ampliadas están en `js/explain.js`; las pruebas fallan si una regla no tiene la suya. Las detecciones menos fiables llevan la etiqueta **Revisar a mano** y un apartado **¿Es un aviso real? Cómo comprobarlo** con algo concreto que mirar o probar (`CHECK` en `js/explain.js`; las pruebas exigen uno por cada regla de confianza baja).

**Para reducir falsos positivos**:
- Lo encontrado en pruebas, ejemplos y documentación (`tests/`, `examples/`, `docs/`…) se muestra aparte y **no cuenta para la nota**, salvo las claves con formato reconocible (AWS, GitHub, Stripe, claves privadas…), que son un problema estén donde estén. En «Opciones avanzadas» se puede pedir que cuenten.
- Las reglas de código no miran dentro de comentarios, docstrings ni cadenas de texto (las que buscan precisamente en cadenas, como URLs o SQL, llevan `inString: true` en `js/rules.js`).
- Los secretos ignoran valores de relleno (`changethis`, `foobar`, `incorrect`…) y referencias (`settings.X`, `${{ secrets.X }}`, `process.env.X`).
- Una librería con rango (`^1.2.3`) cuya versión arreglada ya entra en el rango se marca como baja: una instalación nueva ya trae el arreglo.
- `.npmrc` y similares solo se marcan si guardan credenciales; las librerías publicadas no necesitan archivo de bloqueo, y las comprobaciones de proyecto (helmet, límite de intentos, GraphQL) solo miran el código del proyecto.

**Puntuación**: 0-100 con nota A-F. Con un hallazgo crítico la nota máxima es 49; con uno alto, 74. Veredicto: *Sin vulnerabilidades graves* / *Revisar antes de publicar* / *No apto todavía*.

### Ignorar falsos positivos

En el código, con un comentario en la misma línea o en la anterior (cualquier sintaxis de comentario):

```js
eval(expr) // reposhield-ignore inj-eval -- solo se evalúan datos internos
// reposhield-ignore-next-line secret-hardcoded -- clave de pruebas
const key = "…";
```

Sin ids de regla se ignoran todas las reglas de esa línea. O para todo el proyecto, con un `.reposhield.json` en la raíz:

```json
{ "ignore": [
  { "rule": "inj-eval", "path": "scripts/**", "reason": "Herramientas internas" },
  { "path": "docs/" },
  { "rule": "repo-no-security-md", "reason": "Lo gestiona la organización" },
  { "package": "lodash", "reason": "Pendiente de migrar (#123)" }
] }
```

Cada entrada necesita `rule` (texto o lista), `path` (glob con `*`, `**` y `?`) o `package`; si lleva varios, deben cumplirse todos. Los hallazgos ignorados no cuentan en la puntuación y aparecen aparte al final del informe, con su motivo.

Es un análisis estático: encuentra patrones de riesgo, puede dar falsos positivos y no detecta fallos de lógica de negocio. No sustituye a una auditoría profesional.

## Estructura

![Cómo se hace un análisis: las entradas, el worker con el motor y las reglas, el informe y OSV.dev](docs/diagrams/architecture.svg)

```
index.html            Interfaz + sprite de iconos SVG
css/styles.css        Estilos (claro/oscuro, móvil, impresión)
js/app.js             UI: navegación, informe, filtros, exportación MD/JSON/PDF
js/worker.js          Web Worker: orquesta descarga, análisis y dependencias
js/scanner.js         Motor de reglas, comprobaciones de proyecto y puntuación
js/rules.js           Catálogo de reglas con explicaciones y soluciones
js/owasp.js           OWASP Top 10 Web 2025, API 2023 y Mobile 2024 explicados, equivalencias entre listas y niveles de gravedad
js/github.js          Acceso a GitHub (API + raw)
js/local.js           Acceso a una carpeta local (solo en la app de escritorio)
js/deps.js            Lectura de manifiestos y consulta a OSV.dev
js/engine.js          Puente JS ↔ WebAssembly (con respaldo en JS)
js/charts.js          Gráficos SVG (indicador, anillo, barras por categoría)
js/suppress.js        Hallazgos ignorados (comentarios reposhield-ignore y .reposhield.json)
js/explain.js         Explicación ampliada de cada regla: ataque, impacto, ejemplo de código y referencias
wasm/engine.wat       Código fuente del motor WebAssembly
wasm/engine.wasm      Motor compilado
sw.js                 Service worker (funciona sin conexión)
manifest.webmanifest  Manifiesto PWA
electron/main.js      App de escritorio: ventana, protocolo app://, carpetas elegidas, CSP y permisos
electron/preload.js   Lo único que la página puede pedir al escritorio: elegir una carpeta
package.json          Electron y electron-builder (solo para la app de escritorio)
.reposhield.json      Hallazgos que RepoShield ignora al analizarse a sí mismo, con su motivo
tests/                Pruebas de reglas (tests/index.html), de interfaz/PDF (run_ui_tests.py + ui-fixture.js)
                      y de seguridad del escritorio (run_desktop_tests.py + desktop-harness.js)
tools/                Compilación del WASM y generación de iconos
```

## Desarrollo

```bash
# Recompilar el motor WASM (y ejecutar sus pruebas)
pip install wasmtime
python3 tools/build_wasm.py

# Pruebas de reglas en Chromium sin interfaz
pip install playwright && playwright install chromium
python3 tests/run_browser_tests.py
# …o abre http://localhost:8000/tests/index.html

# Pruebas de interfaz y PDF (formulario, informe, Markdown, impresión en claro/oscuro)
python3 tests/run_ui_tests.py

# Pruebas de seguridad de la app de escritorio (necesita npm install y una pantalla, o xvfb-run)
python3 tests/run_desktop_tests.py

# Regenerar iconos PNG
python3 tools/make_icons.py

# Notas con repositorios reales (necesita red; ~15 consultas a GitHub, o GITHUB_TOKEN=…)
.venv/bin/python tools/fp_benchmark.py
```

Tras cambiar reglas, `tools/fp_benchmark.py` comprueba que proyectos bien mantenidos (Express, Flask, la plantilla de FastAPI, un ejemplo Android) no suspenden por falsos positivos y que NodeGoat, vulnerable a propósito, sigue suspendiendo.

**Añadir una regla**: añade un objeto a `RULES` en `js/rules.js` (categoría web y, si hace falta, `api` / `mobile`; gravedad, confianza, lenguajes, expresión regular, `what` y `fix`), su explicación en `js/explain.js` (`attack`, `impact`, `code`, `refs`) y un caso en `tests/rules.test.js`. Las pruebas avisan de las reglas sin caso o sin explicación.

Si cambias archivos de la app, sube `CACHE` en `sw.js` para que los usuarios instalados reciban la nueva versión.

**Cambiar `electron/main.js`**: cada protección tiene su prueba en `tests/desktop-harness.js`, que arranca el `main.js` real con un repositorio git malicioso y una carpeta con un enlace simbólico hacia fuera. Si añades una protección, añade su prueba y comprueba que falla al quitarla.

## Licencia

[MIT](LICENSE).
