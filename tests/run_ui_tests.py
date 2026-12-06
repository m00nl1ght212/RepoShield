#!/usr/bin/env python3
"""Pruebas de la interfaz y del PDF en Chromium sin interfaz.

Comprueban lo que las pruebas de reglas no ven: el formulario (tipo de proyecto,
historial), el informe (listas OWASP según el tipo, avisos, ignorados), la
exportación a Markdown y el documento de impresión/PDF en tema claro y oscuro.
No hace falta conexión: usan un informe de ejemplo (tests/ui-fixture.js).

Requiere: pip install playwright && playwright install chromium
"""
import functools, http.server, pathlib, re, sys, threading
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(ROOT)))
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{srv.server_address[1]}/index.html"

passed, failures = 0, []


def check(name, cond, detail=""):
    global passed
    if cond:
        passed += 1
    else:
        failures.append(f"{name}: {detail}")


def new_page(browser, scheme="light", locale="es-ES"):
    # Sin service worker: así siempre se prueban los archivos actuales, no los de la caché
    ctx = browser.new_context(locale=locale, color_scheme=scheme, viewport={"width": 1100, "height": 1000}, service_workers="block", accept_downloads=True)
    # Sin red: GitHub no responde salvo que la prueba lo simule (las rutas añadidas después tienen prioridad)
    ctx.route("https://api.github.com/**", lambda r: r.abort())
    ctx.route("https://raw.githubusercontent.com/**", lambda r: r.abort())
    page = ctx.new_page()
    page.js_errors = []
    page.on("pageerror", lambda e: page.js_errors.append(str(e)))
    # La portada esconde las opciones en un desplegable: abierto para poder pulsarlas
    page.add_init_script("addEventListener('DOMContentLoaded', () => { const m = document.getElementById('more'); if (m) m.open = true; })")
    page.goto(BASE)
    page.evaluate("localStorage.clear()")
    return page


def open_report(page, **opts):
    """Guarda un informe de ejemplo y lo abre como lo haría la app al recargar."""
    page.evaluate("async (o) => (await import('/tests/ui-fixture.js')).storeReport(o)", opts)
    page.goto(BASE + "#/informe")
    page.reload()
    page.wait_for_selector("#view-report:not([hidden]) .summary-grid")


def page_count(pdf_bytes):
    return len(re.findall(rb"/Type\s*/Page(?!s)", pdf_bytes))


def wait_until(page, cond, timeout=5000):
    """La CSP de la app impide wait_for_function: se consulta cada 50 ms."""
    for _ in range(timeout // 50):
        if cond():
            return True
        page.wait_for_timeout(50)
    return cond()


def test_home(browser):
    page = new_page(browser)
    page.reload()
    body = page.inner_text("body")
    check("inicio", "WebAssembly" not in body and "WASM" not in body, "la portada menciona WebAssembly")

    # El tipo no se pregunta: lo decide el análisis. Escribir no consulta GitHub (ni gasta el límite)
    check("tipo", page.locator("input[name=ptype]").count() == 0, "sigue la pregunta del tipo de proyecto")
    calls = []
    page.context.route("https://api.github.com/**", lambda r: (calls.append(r.request.url), r.abort()))
    page.fill("#repo-input", "demo/repo")
    page.wait_for_timeout(700)
    check("tipo", not calls, f"escribir consulta GitHub: {calls}")
    examples = page.eval_on_selector_all("[data-example]", "els => els.map(e => e.dataset.types)")
    check("tipo", examples and all(examples), f"ejemplos sin tipo: {examples}")

    # Borrar historial (pide confirmación)
    hist = [{"target": f"demo/r{i}", "input": f"demo/r{i}", "types": ["web"], "score": 70, "grade": "C", "verdict": "warn",
             "bySev": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}, "date": "2026-11-27T10:00:00Z"} for i in range(5)]
    page.evaluate("h => localStorage.setItem('rs-history', JSON.stringify(h))", hist)
    page.reload()
    # Una fila con los cuatro últimos, visible sin abrir el desplegable
    page.evaluate("document.getElementById('more').open = false")
    check("historial", page.locator(".hist-item").count() == 4 and page.is_visible("#history"), "no se muestran los cuatro últimos análisis")
    widths = page.eval_on_selector_all(".hist-item", "els => els.map(e => Math.round(e.getBoundingClientRect().width))")
    check("historial", max(widths) - min(widths) <= 2, f"no ocupan lo mismo: {widths}")
    check("historial", "Web ·" in page.inner_text("#history-list"), "el historial no muestra el tipo")
    page.once("dialog", lambda d: d.dismiss())
    page.click("#clear-history")
    check("historial", page.locator(".hist-item").count() == 4, "cancelar no debería borrar")
    page.once("dialog", lambda d: d.accept())
    page.click("#clear-history")
    check("historial", page.locator(".hist-item").count() == 0 and page.is_hidden("#history"), "aceptar debería vaciar y ocultar la lista")
    check("historial", page.evaluate("localStorage.getItem('rs-history')") is None, "sigue guardado en localStorage")
    check("errores", not page.js_errors, f"inicio: {page.js_errors}")
    page.context.close()


def test_report_single_type(browser):
    page = new_page(browser)
    open_report(page, types=["web"], profile="web")
    rep = page.inner_text("#view-report")
    check("informe", page.locator("#view-report .std-switch").count() == 0, "con un solo tipo no debe haber selector de lista")
    # Con un solo tipo no hay barra arriba: el tipo va en las fichas de «Qué cubre este análisis»
    check("informe", page.locator(".std-bar").count() == 0 and "Web" in page.text_content("#view-report .scope-tiles"), "el tipo de proyecto")
    check("informe", "OWASP TOP 10 (2025)" in page.inner_text("#cat-title").upper(), page.inner_text("#cat-title"))
    for other in ["Mobile Top 10", "API Security Top 10", "Clasificación OWASP:"]:
        check("informe", other not in rep, f"aparece «{other}» en un informe solo web")
    check("informe", "parece incluir" not in rep, "aviso de tipo sin motivo")
    check("informe", "omitido" not in rep and page.locator(".notices").count() == 0, "no debería avisar de lo omitido a propósito")
    check("informe", "El resto son imágenes, documentación" in (page.get_attribute("#view-report .scope-tile", "data-tip") or ""), "el alcance no explica lo no analizado")
    check("informe", "WebAssembly" not in rep, "el informe menciona WebAssembly")

    # Ignorados y ayuda para ignorar
    check("ignorados", page.locator("#suppressed .sup-list li").count() == 1, "debería listar 1 hallazgo ignorado")
    check("ignorados", "Script de desarrollo" in page.text_content("#suppressed"), "no muestra el motivo")
    aside = page.text_content("#aside") or ""
    check("aparte", "En pruebas, ejemplos y documentación" in aside and "tests/test_cli.py:8" in aside and "no cuenta para la nota" in aside, f"sección aparte: {aside[:200]}")
    check("aparte", "tests/test_cli.py" not in page.text_content("#findings"), "lo de pruebas no debería estar en la lista principal")
    # Tarjeta: lo esencial a la vista y en este orden; el resto, plegado en «Saber más»
    card = page.locator(".group", has_text="vía eval()").first
    card.evaluate("d => d.open = true")
    txt = card.inner_text().lower()
    pos = [txt.find(h) for h in ["lo primero", "¿qué hemos encontrado?", "dónde está", "¿qué podría pasar?", "cómo solucionarlo", "saber más"]]
    check("tarjeta", -1 not in pos and pos == sorted(pos), f"orden de la tarjeta: {pos}")
    check("tarjeta", "¿cómo lo aprovecharía un atacante?" not in txt and "antes y después" not in txt, "«Saber más» debería empezar plegado")
    low = page.locator(".group", has_text="http://").first
    low.evaluate("d => d.open = true")
    low_txt = low.inner_text()
    check("tarjeta", "Cómo comprobarlo" in low_txt and "https://" in low_txt, "falta «Cómo comprobarlo» en una detección orientativa")
    check("tarjeta", "Cómo comprobarlo" not in txt.replace("¿es un aviso real?", ""), "una detección fiable no necesita «Cómo comprobarlo»")
    check("explicación", page.locator("#view-report .attack-tech").count() > 0 and page.locator("#view-report .attack-tech[open]").count() == 0, "el detalle técnico debería empezar plegado")
    page.evaluate("document.querySelectorAll('#view-report details').forEach(d => d.open = true)")
    help_txt = page.inner_text("#view-report")
    check("ignorados", "// reposhield-ignore inj-eval -- motivo" in help_txt, "falta el comentario para ignorar en JS")
    check("ignorados", '"package": "lodash"' in help_txt, "falta la ayuda para ignorar una librería")

    # Explicación ampliada en la tarjeta (uso de eval en src/a.js → ejemplo en JavaScript)
    card = page.locator(".group", has_text="vía eval()").first
    body = card.inner_text()
    for h in ["¿Qué hemos encontrado?", "¿Qué podría pasar?", "¿Cómo lo aprovecharía un atacante?", "Ejemplo: antes y después", "Cómo solucionarlo", "Para saber más"]:
        check("explicación", h.upper() in body.upper(), f"falta «{h}» en la tarjeta")
    plain = card.locator(".attack > p").inner_text()
    check("explicación", 60 < len(plain) < 340 and "eval" not in plain and "«" not in plain, f"el ataque no empieza en lenguaje sencillo: {plain}")
    tech = card.locator(".attack-tech")
    check("explicación", tech.evaluate("d => d.tagName === 'DETAILS'") and "Detalles técnicos" in tech.inner_text(), "el detalle técnico no es desplegable")
    check("explicación", "child_process" in tech.locator("p").text_content(), "falta el detalle técnico del ataque")
    check("explicación", "JavaScript" in card.locator(".code-compare h4").inner_text() and "JSON.parse" in card.locator(".cc-good").inner_text(), "el ejemplo no es el de JavaScript")
    hrefs = card.locator(".refs a").evaluate_all("as => as.map(a => a.href)")
    check("explicación", any("cwe.mitre.org/data/definitions/95" in h for h in hrefs), f"falta el enlace a CWE-95: {hrefs}")
    term = card.locator(".g-term").inner_text()
    check("explicación", term == "CWE-95", f"referencia CWE de eval(): {term}")
    deps_txt = page.inner_text(".deps-card")
    check("explicación", "¿Cómo lo aprovecharía un atacante?".upper() in deps_txt.upper() and "CWE-1395" in deps_txt, "el bloque de librerías no trae la explicación")

    # Exportación a Markdown
    with page.expect_download() as dl:
        page.click("#export-md")
    md = pathlib.Path(dl.value.path()).read_text(encoding="utf-8")
    check("markdown", "- Tipo de proyecto: Web" in md, "falta el tipo de proyecto")
    check("markdown", "### OWASP Top 10 (2025)" in md and "Mobile Top 10" not in md and "API Security" not in md, "debería traer solo la lista web")
    check("markdown", "## Hallazgos ignorados (1)" in md and "Script de desarrollo" in md, "faltan los ignorados")
    check("markdown", "## En pruebas, ejemplos y documentación (1)" in md and "tests/test_cli.py:8" in md, "falta lo encontrado en pruebas")
    check("markdown", "**Cómo lo aprovecharía un atacante:**" in md and "**Para saber más:**" in md and "```" in md, "faltan las explicaciones ampliadas")
    # «Arréglalo con tu IA»: el prompt lista los problemas y apunta al comprobador y al servidor MCP
    page.click(".report-actions .fix-prompt")
    check("prompt", wait_until(page, lambda: page.is_visible("#prompt-dialog")), "no se abre el diálogo del prompt")
    prompt = page.input_value("#prompt-text")
    check("prompt", "tools/check.mjs" in prompt and "tools/mcp.mjs" in prompt and "reposhield-ignore-next-line" in prompt, "el prompt no explica cómo comprobar")
    check("prompt", "1. [" in prompt and "Cómo arreglarlo" in prompt, "el prompt no lista los problemas")
    page.click("#prompt-close")
    check("prompt", page.is_hidden("#prompt-dialog"), "el diálogo no se cierra")
    check("prompt", page.locator(".next-steps .fix-prompt").count() == 0, "«Qué hacer ahora» no debería repetir el botón")
    check("errores", not page.js_errors, f"informe: {page.js_errors}")
    page.context.close()


def test_report_multi_type(browser):
    page = new_page(browser, "dark")
    open_report(page, types=["web", "api"], profile="mobile")
    tabs = page.locator("#view-report .std-opt").all_inner_texts()
    check("varios tipos", tabs == ["Web", "API"], f"pestañas: {tabs}")
    notes = " ".join(page.locator(".notices li").all_inner_texts())
    check("varios tipos", "parece incluir una app móvil" in notes and page.inner_text("#switch-types") == "Incluir Móvil", f"falta el aviso de tipo: {notes}")
    page.click("#view-report .std-opt[data-std=api]")
    check("varios tipos", "API SECURITY TOP 10" in page.inner_text("#cat-title").upper(), page.inner_text("#cat-title"))
    check("varios tipos", "Mobile Top 10" not in page.inner_text("#view-report"), "aparece la lista móvil")
    check("errores", not page.js_errors, f"varios tipos: {page.js_errors}")
    page.context.close()


def test_print(browser):
    pages = {}
    for scheme in ["light", "dark"]:
        page = new_page(browser, scheme)
        open_report(page, types=["web"], profile="web")
        page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
        pr = page.inner_text("#print-report")
        check("pdf", pr.strip() != "", f"{scheme}: el documento de impresión está vacío")
        check("pdf", "RESUMEN DE PROBLEMAS" in pr.upper() and "P1" in pr and "L1" in pr, f"{scheme}: falta la tabla resumen")
        check("pdf", "Mobile Top 10" not in pr and "API Security" not in pr, f"{scheme}: el PDF menciona otras listas")
        check("pdf", "CÓMO LO APROVECHARÍA UN ATACANTE" in pr.upper() and "INSEGURO" in pr.upper() and "cwe.mitre.org" in pr, f"{scheme}: el PDF no trae las explicaciones ampliadas")
        # Mismo orden que la tarjeta de la web; «Saber más» al final de cada problema
        item = page.locator("#print-report .pr-item", has_text="vía eval()").first.inner_text().lower()
        pos = [item.find(h) for h in ["lo primero", "qué hemos encontrado", "dónde está", "qué podría pasar", "cómo solucionarlo", "saber más", "cómo lo aprovecharía un atacante"]]
        check("pdf", -1 not in pos and pos == sorted(pos), f"{scheme}: orden del detalle en el PDF: {pos}")
        check("pdf", "cómo comprobarlo" not in item, f"{scheme}: una detección fiable no necesita «Cómo comprobarlo»")
        check("pdf", "cwe-95" in item, f"{scheme}: falta el nombre técnico y su CWE en el PDF")
        low = page.locator("#print-report .pr-item", has_text="http://").first.inner_text()
        check("pdf", "Cómo comprobarlo" in low and "https://" in low, f"{scheme}: falta «Cómo comprobarlo» en una detección orientativa")
        check("pdf", page.title().startswith("reposhield-demo_repo-"), f"{scheme}: nombre sugerido «{page.title()}»")
        ids = page.eval_on_selector_all("#print-report td.m span", "els => els.map(e => getComputedStyle(e).whiteSpace)")
        check("pdf", ids and all(w == "nowrap" for w in ids), f"{scheme}: los CVE pueden partirse ({ids})")

        page.emulate_media(media="print")
        bg = page.evaluate("getComputedStyle(document.body).backgroundColor")
        ink = page.evaluate("getComputedStyle(document.querySelector('.pr')).color")
        check("pdf", bg == "rgb(255, 255, 255)", f"{scheme}: fondo al imprimir {bg}")
        check("pdf", ink == "rgb(11, 26, 36)", f"{scheme}: texto al imprimir {ink}")
        check("pdf", page.is_hidden("#main") and page.is_hidden(".topbar"), f"{scheme}: se imprime la pantalla además del documento")
        pdf = page.pdf(format="A4", print_background=True)
        pages[scheme] = page_count(pdf)
        # 7: la tabla resumen lleva los pasos de «Qué hacer ahora» y el anexo la leyenda de gravedades
        check("pdf", 1 <= pages[scheme] <= 7, f"{scheme}: {pages[scheme]} páginas para un informe pequeño")

        page.emulate_media(media="screen")
        page.evaluate("window.dispatchEvent(new Event('afterprint'))")
        check("pdf", page.inner_text("#print-report").strip() == "" and not page.title().startswith("reposhield-demo"), f"{scheme}: no se limpia tras imprimir")
        check("errores", not page.js_errors, f"pdf {scheme}: {page.js_errors}")
        page.context.close()
    check("pdf", pages["light"] == pages["dark"], f"el tema cambia el PDF: {pages}")

    # Fuera del informe (p. ej. la guía) se imprime la página normal, en claro
    page = new_page(browser, "dark")
    open_report(page, types=["web"], profile="web")
    page.goto(BASE + "#/guia")
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    page.emulate_media(media="print")
    check("pdf", page.inner_text("#print-report").strip() == "", "en la guía no debería generarse el informe")
    check("pdf", page.is_visible("#view-guide"), "la guía debería imprimirse")
    check("pdf", page.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(255, 255, 255)", "la guía se imprime en oscuro")
    ink = page.evaluate("getComputedStyle(document.querySelector('#guide-title')).color")
    check("pdf", sum(map(int, re.findall(r"\d+", ink)[:3])) < 200, f"la guía se imprime con texto claro sobre blanco ({ink})")
    page.context.close()


def test_token_retry(browser):
    """Con el límite de GitHub agotado, la pantalla de error enlaza al token ya rellenado y repite el análisis con él."""
    auths = []

    def github(route):
        auth = route.request.headers.get("authorization")
        auths.append(auth)
        cors = {"access-control-allow-origin": "*", "access-control-expose-headers": "x-ratelimit-reset"}
        if auth:
            route.fulfill(status=404, headers=cors, body="{}")
        else:
            route.fulfill(status=403, headers={**cors, "x-ratelimit-reset": "2000000000"}, body="{}")

    page = new_page(browser)
    page.context.route("https://api.github.com/**", github)
    page.reload()
    page.fill("#repo-input", "demo/app")
    page.press("#repo-input", "Enter")
    check("token", wait_until(page, lambda: page.is_visible("#view-error")), "no aparece el error del límite")
    check("token", page.is_visible("#token-fix") and "60 consultas" in page.inner_text("#error-hint"), "no se ofrece pegar un token")
    link = page.get_attribute("#token-link", "href")
    check("token", link.startswith("https://github.com/settings/personal-access-tokens/new?") and "contents=read" in link and "demo%2Fapp" in link and "target_name" not in link, f"enlace del token: {link}")
    page.fill("#token-retry", "github_pat_prueba")
    page.click("#token-fix button[type=submit]")
    check("token", wait_until(page, lambda: "Bearer github_pat_prueba" in auths), "el nuevo intento no usa el token")
    check("token", wait_until(page, lambda: page.is_visible("#view-error") and "No se encontró" in page.inner_text("#error-title")), "tras el token debería llegar el error siguiente")
    link = page.get_attribute("#token-link", "href")
    check("token", "target_name=demo" in link and "app" in page.inner_text("#token-step2"), f"repositorio privado: {link}")
    page.evaluate("location.hash = '#/'")
    wait_until(page, lambda: page.is_visible("#repo-input"))
    page.fill("#repo-input", "esto no es una dirección")
    page.press("#repo-input", "Enter")
    check("token", wait_until(page, lambda: page.is_visible("#view-error")) and page.is_hidden("#token-fix"), "un error que no es de GitHub no debería ofrecer el token")
    # Lo escrito se recuerda aunque el análisis falle, y el buscador lo sugiere tras recargar
    page.reload()
    recent = page.eval_on_selector_all("#recent-inputs option", "os => os.map(o => o.value)")
    check("recientes", recent[:2] == ["esto no es una dirección", "demo/app"], f"sugerencias del buscador: {recent}")
    check("errores", not page.js_errors, f"token: {page.js_errors}")
    page.context.close()


def test_gaps(browser):
    """Solo se avisa del código que queda sin analizar, con un botón para analizarlo todo."""
    page = new_page(browser)
    page.add_init_script("window.Worker = class { constructor() { window.__scans ||= []; } postMessage(d) { window.__scans.push(d); } terminate() {} }")
    open_report(page, meta={"cappedFiles": 200, "maxFiles": 2000, "bigCount": 1, "bigFiles": ["frontend/three.js"]})
    # El límite (pide actuar) va arriba; los archivos grandes solo explican, en «Qué cubre este análisis»
    notes = " ".join(page.locator(".notices li, .scope-notes li").all_text_contents())
    check("huecos", "No se han analizado 200 archivos de código" in notes and re.search(r"límite de 2[.,]?000 archivos", notes), f"falta el aviso del límite: {notes}")
    check("huecos", "demasiado grandes" in notes and "frontend/three.js" in notes, f"falta el aviso de archivos grandes: {notes}")
    page.click("#scan-all")
    sent = page.evaluate("(window.__scans || []).map((d) => d.options.maxFiles)")
    check("huecos", sent == [0], f"«Analizar todo» debería quitar el límite: {sent}")
    check("errores", not page.js_errors, f"huecos: {page.js_errors}")
    page.context.close()


def test_switch_types(browser):
    """Si el código muestra una API que no se marcó, se añade en el mismo análisis; quitarla y
    volver a incluirla usa la otra versión ya preparada, sin consultar de nuevo a GitHub."""
    page = new_page(browser)
    # Worker falso: responde como el real, con la versión de solo lo marcado en «alt»
    page.add_init_script("""window.Worker = class {
      constructor() { window.__scans ||= []; }
      async postMessage(d) {
        window.__scans.push(d);
        const { sampleReport } = await import('/tests/ui-fixture.js');
        const result = sampleReport({ types: ['web', 'api'], profile: 'api' });
        result.meta.profile = { std: 'api', types: ['web', 'api'] };
        result.meta.addedTypes = ['api'];
        result.alt = sampleReport({ types: ['web'], profile: 'api' });
        result.alt.meta.profile = result.meta.profile;
        this.onmessage({ data: { type: 'done', result } });
      }
      terminate() {} }""")
    page.reload()
    tabs = lambda: page.locator("#view-report .std-opt").all_inner_texts()
    page.fill("#repo-input", "demo/repo")
    page.press("#repo-input", "Enter")
    page.wait_for_selector("#switch-types")
    check("tipos", tabs() == ["Web", "API"] and page.inner_text("#switch-types") == "Quitar API", f"la API no entra en el mismo análisis: {tabs()}")
    check("tipos", '"alt"' not in page.evaluate("localStorage.getItem('rs-last')"), "se guarda la otra versión")
    page.click("#switch-types")
    page.wait_for_function("document.querySelector('#switch-types')?.textContent === 'Incluir API'")
    check("tipos", tabs() == [] or tabs() == ["Web"], f"tras quitar la API: {tabs()}")
    page.click("#switch-types")
    page.wait_for_function("document.querySelector('#switch-types')?.textContent === 'Quitar API'")
    check("tipos", tabs() == ["Web", "API"], f"tras volver a incluirla: {tabs()}")
    check("tipos", page.evaluate("window.__scans.length") == 1, f"se lanzaron {page.evaluate('window.__scans.length')} análisis")

    # Desde el formulario, el análisis siempre empieza con el tipo sin decidir
    page.click('[data-nav="home"]')
    page.wait_for_selector("#view-home:not([hidden])")
    page.press("#repo-input", "Enter")
    page.wait_for_function("window.__scans.length === 2")
    check("tipos", page.evaluate("window.__scans[1].options.types") is None, "tras volver, sin tocar las casillas debería analizar en automático")
    check("errores", not page.js_errors, f"tipos: {page.js_errors}")
    page.context.close()


def test_local_folder(browser):
    """App de escritorio: se elige una carpeta y el worker la lee de la dirección que da la app (aquí, simulada en /__local/k1/)."""
    folder = {"server.js": "const x = eval(req.query.code);\n", "package.json": '{"name":"demo","private":true}',
              "config.js": 'const k = "AKIAIOSFODNN7ABCDEFG";\n', "nuevo.js": 'const k = "AKIAIOSFODNN7ABCDEFG";\n'}
    # nuevo.js aún no está en ningún commit: la clave no ha llegado al historial
    listing = {"files": [{"path": p, "size": len(t), **({"untracked": True} if p == "nuevo.js" else {})} for p, t in folder.items()],
               "git": {"branch": "main", "sha": "abc1234def"}}

    def local(route):
        rel = route.request.url.split("/__local/k1/", 1)[1]
        if not rel:
            return route.fulfill(json=listing)
        route.fulfill(body=folder[rel]) if rel in folder else route.fulfill(status=404, body="")

    page = new_page(browser)
    check("carpeta", page.is_hidden("#folder-pick"), "en el navegador no debería ofrecerse analizar una carpeta")
    check("carpeta", "Cualquier otra web" in page.inner_text(".flow") and page.is_hidden("#flow-folder"), "en el navegador el diagrama ofrece webs y no carpetas")
    page.context.route("**/__local/k1/**", local)
    page.add_init_script("window.reposhieldDesktop = { pickFolder: async () => { window.__picks = (window.__picks || 0) + 1; return { base: location.origin + '/__local/k1/', name: 'demo', path: '/home/u/demo' }; } }")
    page.reload()
    check("carpeta", "cualquier web" not in page.inner_text("#repo-help") and "carpeta de tu equipo" in page.inner_text("#home-lead"), "en el escritorio la portada no debe ofrecer webs y sí carpetas")
    page.click("#folder-btn")
    page.wait_for_selector("#view-report:not([hidden]) .summary-grid", timeout=20000)
    head = " ".join(page.inner_text(".report-head").split())
    check("carpeta", "Carpeta local" in head and "main" in head and "último commit abc1234" in head, f"cabecera: {head}")
    check("carpeta", page.locator(".report-head h1 a").count() == 0, "una carpeta local no tiene enlace")
    check("carpeta", "vía eval()" in page.inner_text("#findings"), "no encontró el eval de server.js")
    check("carpeta", "lo que excluye .gitignore no se mira" in page.text_content(".scope-notes"), "falta el aviso de carpeta local")
    aws = page.locator("details.group", has_text="Clave de acceso de AWS")
    check("sin commit", aws.count() == 2, f"la clave sin commit debería ir en su propio grupo: {aws.count()} grupos")
    page.evaluate("document.querySelectorAll('details.group').forEach(d => d.open = true)")
    fresh = page.locator("details.group", has_text="Sin commit todavía")
    body = fresh.first.inner_text() if fresh.count() else ""
    check("sin commit", fresh.count() == 1 and "nuevo.js" in body and "config.js" not in body, f"grupo sin commit: {body[:200]}")
    check("sin commit", "Aún hay tiempo" in body and "Lo primero: Quitar el valor del archivo antes de hacer commit" in body and "historial de Git con" not in body, f"pasos sin commit: {body[:600]}")
    old = aws.filter(has_not_text="Sin commit todavía").first.inner_text()
    check("sin commit", "config.js" in old and "Desactivar la clave" in old and "Aún hay tiempo" not in old, f"la clave con commit debería mantener sus pasos: {old[:300]}")
    page.click("#rescan")
    page.wait_for_selector("#view-report:not([hidden]) .summary-grid", timeout=20000)
    check("carpeta", page.evaluate("window.__picks") == 1, "volver a analizar no debería pedir otra vez la carpeta")
    check("errores", not page.js_errors, f"carpeta: {page.js_errors}")
    page.context.close()


def test_osv_optout(browser):
    """Se puede analizar sin consultar OSV.dev, y el informe lo dice; en una carpeta, avisa de lo que se envió."""
    page = new_page(browser)
    page.add_init_script("window.Worker = class { constructor() { window.__scans ||= []; } postMessage(d) { window.__scans.push(d); } terminate() {} }")
    page.reload()
    check("osv", page.is_checked("#osv-check"), "OSV.dev debería consultarse por defecto")
    page.evaluate("document.querySelector('.advanced').open = true")
    page.uncheck("#osv-check")
    page.fill("#repo-input", "demo/app")
    page.press("#repo-input", "Enter")
    wait_until(page, lambda: page.evaluate("(window.__scans || []).length") == 1)
    check("osv", page.evaluate("window.__scans[0].options.osv") is False, "debería enviarse osv: false al worker")
    open_report(page, meta={"deps": 12, "depsSkipped": True})
    notes = page.inner_text(".notices")
    check("osv", "No se han consultado las 12 librerías en OSV.dev" in notes, f"falta el aviso: {notes}")
    check("osv", "12 librerías sin consultar" in page.inner_text(".report-head"), "la cabecera debería decir «sin consultar»")
    open_report(page, meta={"deps": 12, "kind": "local", "git": True})
    check("osv", "Si alguna es un paquete privado" in page.text_content(".scope-notes"), "en una carpeta debería avisar de lo enviado a OSV.dev")
    check("errores", not page.js_errors, f"osv: {page.js_errors}")
    page.context.close()


def test_mobile(browser):
    """En el móvil más estrecho (320 px) nada debe obligar a desplazarse en horizontal."""
    page = new_page(browser, "dark")
    page.set_viewport_size({"width": 320, "height": 800})
    page.reload()
    width = lambda: page.evaluate("document.documentElement.scrollWidth")
    check("móvil", width() <= 320, f"la portada mide {width()} px de ancho")
    open_report(page, types=["web", "api", "mobile"])
    page.evaluate("document.querySelectorAll('#view-report details').forEach(d => d.open = true)")
    check("móvil", width() <= 320, f"el informe mide {width()} px de ancho")
    page.context.close()


SPANISH = re.compile(r"[¿¡áéíóúñÁÉÍÓÚÑ]|\b(?:el|los|las|del|que|para|con|una|cómo|qué)\b")


def test_english(browser):
    """Con el navegador en inglés, la interfaz, el informe, el PDF y la guía salen en inglés; el botón vuelve al español."""
    page = new_page(browser, locale="en-US")
    page.reload()
    check("inglés", page.evaluate("document.documentElement.lang") == "en" and page.inner_text("#view-home h1") == "Is your project secure?", page.inner_text("#view-home h1"))
    check("inglés", page.inner_text("#lang-btn") == "ES" and page.get_attribute("#lang-btn", "aria-label") == "Cambiar a español", "botón de idioma")
    home = page.inner_text("body")
    check("inglés", not SPANISH.search(home), f"portada con texto en español: {SPANISH.search(home)}")

    open_report(page, types=["web", "api", "mobile"])
    page.evaluate("document.querySelectorAll('#view-report details').forEach(d => d.open = true)")
    rep = page.inner_text("#view-report")
    for s in ["What did we find?", "Code injection via eval()", "Code injection occurs when", "How to fix it", "How would an attacker exploit it?", "CWE-95"]:
        check("inglés", s.upper() in rep.upper(), f"falta «{s}» en el informe")  # algunos títulos van en mayúsculas por CSS
    hit = SPANISH.search(rep.replace("Script de desarrollo", ""))  # el motivo lo escribe el usuario
    check("inglés", not hit, f"informe con texto en español: «{hit and rep[max(0, hit.start() - 60):hit.end() + 60]}»")

    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    pdf = page.inner_text("#print-report").replace("Script de desarrollo", "")
    hit = SPANISH.search(pdf)
    check("inglés", "Summary of problems" in pdf and not hit, f"PDF con texto en español: «{hit and pdf[max(0, hit.start() - 60):hit.end() + 60]}»")
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")

    page.goto(BASE + "#/guia")
    guide = page.inner_text("#view-guide")
    check("inglés", "How to prevent it" in guide and "Broken access control" in guide and not SPANISH.search(guide), f"guía: {SPANISH.search(guide)}")

    # El botón cambia al español y lo recuerda; un informe en inglés no se muestra en español
    page.goto(BASE)
    check("inglés", page.is_hidden("#lang-btn") and page.inner_text(".lang-home") == "EN", "en la portada el idioma se cambia desde el botón del globo")
    page.click(".lang-home")
    page.wait_for_load_state("load")
    check("inglés", page.evaluate("document.documentElement.lang") == "es" and page.inner_text("#view-home h1") == "¿Es seguro tu proyecto?", "no vuelve al español")
    check("inglés", page.evaluate("localStorage.getItem('rs-lang')") == "es", "no recuerda el idioma")
    check("inglés", page.is_hidden("#nav-report"), "muestra en español un informe generado en inglés")
    check("errores", not page.js_errors, f"inglés: {page.js_errors}")
    page.context.close()


def test_history(browser):
    """Cada análisis se guarda (IndexedDB): el menú y el informe enseñan la evolución solo si hay análisis anteriores."""
    page = new_page(browser)
    page.reload()
    check("historial", page.is_hidden("#nav-history"), "el enlace del historial sale sin nada guardado")
    open_report(page)
    check("historial", page.is_hidden("#history-btn"), "«Evolución» sale sin análisis anteriores")
    # Dos análisis del mismo proyecto: en el segundo ya no está la clave de AWS y sube la nota
    page.evaluate("""async () => {
      const { sampleReport } = await import('/tests/ui-fixture.js');
      const { scans } = await import('/js/history.js');
      const a = sampleReport(); a.meta.scannedAt = '2026-11-20T10:00:00Z';
      const b = sampleReport(); b.findings = b.findings.filter((f) => f.rule !== 'secret-aws'); b.summary.score += 12; b.meta.scannedAt = '2026-11-27T10:00:00Z';
      await scans.add(a); await scans.add(b);
    }""")
    page.reload()
    page.wait_for_selector("#view-report:not([hidden]) .summary-grid")
    check("historial", wait_until(page, lambda: page.is_visible("#nav-history") and page.is_visible("#history-btn")), "no aparecen el enlace del menú ni «Evolución»")
    page.click("#history-btn")
    page.wait_for_selector("#view-history:not([hidden]) table.scans")
    rows = page.locator("table.scans tbody tr")
    check("historial", rows.count() == 2, f"{rows.count()} filas")
    check("historial", page.locator(".score-line .sl-dot").count() == 2, "el gráfico no tiene un punto por análisis")
    newest = rows.first.inner_text()
    check("historial", "1 arreglado" in newest and "+12" in newest, f"fila más reciente: {newest!r}")
    check("historial", "primer análisis" in rows.last.inner_text(), rows.last.inner_text())
    page.locator(".scan-del").first.click()
    check("historial", wait_until(page, lambda: page.locator("table.scans tbody tr").count() == 1), "no se borra un análisis")
    page.locator(".scan-open").first.click()
    page.wait_for_selector("#view-report:not([hidden]) .summary-grid")
    check("historial", page.url.endswith("#/informe") and page.is_hidden("#history-btn"), "abrir un análisis guardado")
    check("errores", not page.js_errors, f"historial: {page.js_errors}")
    page.context.close()


with sync_playwright() as p:
    browser = p.chromium.launch()
    for test in [test_token_retry, test_home, test_report_single_type, test_report_multi_type, test_print, test_mobile, test_gaps, test_switch_types, test_local_folder, test_osv_optout, test_english, test_history]:
        try:
            test(browser)
        except Exception as e:  # un fallo inesperado no debe ocultar el resto
            failures.append(f"{test.__name__}: excepción {type(e).__name__}: {str(e).splitlines()[0]}")
    browser.close()
srv.shutdown()

print(f"{passed} correctas, {len(failures)} fallidas")
for f in failures:
    print("✗ " + f)
sys.exit(1 if failures else 0)
