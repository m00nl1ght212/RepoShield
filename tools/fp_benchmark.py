#!/usr/bin/env python3
"""Prueba de referencia con repositorios reales: ¿da RepoShield notas razonables?

Analiza proyectos bien mantenidos (casi todo lo que salga en ellos es ruido) y uno
vulnerable a propósito (debe seguir suspendiendo). Sirve para comprobar que un cambio
en las reglas no dispara los falsos positivos ni deja de ver los problemas reales.

No forma parte de `./reposhield.sh test`: necesita conexión y gasta unas 3 consultas
de la API de GitHub por repositorio (60 por hora sin token; con GITHUB_TOKEN, 5.000).

Uso: .venv/bin/python tools/fp_benchmark.py [--json carpeta]
"""
import functools, http.server, json, os, pathlib, sys, threading
from urllib.parse import urlencode
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
GRADES = "ABCDF"

# repositorio: (peor nota aceptable, mejor nota aceptable)
EXPECTED = {
    "expressjs/express": ("B", "A"),
    "pallets/flask": ("C", "A"),
    "fastapi/full-stack-fastapi-template": ("D", "A"),
    "android/sunflower": ("C", "A"),
    "OWASP/NodeGoat": ("F", "F"),  # vulnerable a propósito: si aprueba, algo se ha roto
}


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def main():
    out_dir = pathlib.Path(sys.argv[sys.argv.index("--json") + 1]) if "--json" in sys.argv else None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(ROOT)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/"
    token = os.environ.get("GITHUB_TOKEN", "")
    failures = []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for repo, (worst, best) in EXPECTED.items():
            ctx = browser.new_context(service_workers="block")
            page = ctx.new_page()
            if token:  # el campo del token se rellena desde sessionStorage al arrancar
                page.goto(base)
                page.evaluate("(t) => sessionStorage.setItem('rs-token', t)", token)
            page.goto(base + "?" + urlencode({"repo": repo, "tipo": "todo"}))
            page.wait_for_selector("#view-report:not([hidden]), #view-error:not([hidden])", timeout=300000)
            if page.is_visible("#view-error"):
                print(f"  ? {repo:40} error: {page.inner_text('#error-title')}")
                failures.append(repo)
                ctx.close()
                continue
            r = page.evaluate("JSON.parse(localStorage.getItem('rs-last'))")
            if out_dir:
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / (repo.replace("/", "_") + ".json")).write_text(json.dumps(r, ensure_ascii=False))
            s = r["summary"]
            ok = GRADES.index(best) <= GRADES.index(s["grade"]) <= GRADES.index(worst)
            if not ok:
                failures.append(repo)
            sev = " ".join(f"{k[0].upper()}{v}" for k, v in s["bySev"].items() if v)
            expect = worst if worst == best else f"{best}–{worst}"
            print(f"  {'✔' if ok else '✘'} {repo:40} nota {s['grade']} ({s['score']:>3}) esperada {expect:4} · {sev or 'sin hallazgos'} · aparte {len(r.get('aside', []))}")
            ctx.close()
        browser.close()
    srv.shutdown()
    print("Todo dentro de lo esperado." if not failures else f"Fuera de lo esperado: {', '.join(failures)}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
