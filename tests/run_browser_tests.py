#!/usr/bin/env python3
"""Ejecuta tests/index.html en Chromium sin interfaz. Requiere: pip install playwright && playwright install chromium"""
import functools, http.server, pathlib, sys, threading
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass

handler = functools.partial(Quiet, directory=str(ROOT))
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]

with sync_playwright() as p:
    b = p.chromium.launch()
    page = b.new_page(locale="es-ES")
    page.on("pageerror", lambda e: print("ERROR JS:", e))
    page.goto(f"http://127.0.0.1:{port}/tests/index.html")
    page.wait_for_function("window.__TEST_RESULT__", timeout=30000)
    print(page.inner_text("#out"))
    fail = page.evaluate("window.__TEST_RESULT__.fail")
    b.close()
srv.shutdown()
sys.exit(1 if fail else 0)
