#!/usr/bin/env bash
# RepoShield: levantar la herramienta y ponerla a prueba.
#
#   ./reposhield.sh                 Levanta la app en http://127.0.0.1:8000 y abre el navegador
#   ./reposhield.sh serve -p 9000   Igual, en otro puerto (si está ocupado busca uno libre)
#   ./reposhield.sh check           Comprobación rápida: arranca, verifica que todo se sirve bien y para
#   ./reposhield.sh test            check + pruebas de reglas, interfaz y PDF en Chromium sin interfaz (crea .venv la 1.ª vez)
#                                   y de seguridad de la app de escritorio (si se hizo npm install)
#   ./reposhield.sh scan usuario/repo   Analiza un repositorio real en Chromium sin interfaz y muestra el resumen
#
# Opciones: -p|--port PUERTO   --no-open (no abrir el navegador)   -h|--help
#           -t|--tipo web,api,movil|todo   Tipo de proyecto para scan (sin él, se detecta por los archivos)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$ROOT/.venv"
PORT=8000
OPEN=1
CMD="serve"
SCAN_TARGET=""
SCAN_TYPES=""
SERVER_PID=""

if [[ -t 1 ]]; then
  G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; D=$'\e[2m'; N=$'\e[0m'
else
  G=""; R=""; Y=""; B=""; D=""; N=""
fi
ok()   { echo "  ${G}✔${N} $*"; }
fail() { echo "  ${R}✘${N} $*"; FAILED=1; }
info() { echo "${B}$*${N}"; }
die()  { echo "${R}Error:${N} $*" >&2; exit 1; }
FAILED=0

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; }

# ── Argumentos ──────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    serve|check|test) CMD="$1" ;;
    scan) CMD="scan"; SCAN_TARGET="${2:-}"; [[ -n "$SCAN_TARGET" ]] || die "Indica el repositorio: ./reposhield.sh scan usuario/repo"; shift ;;
    -p|--port) PORT="${2:-}"; [[ "$PORT" =~ ^[0-9]+$ ]] || die "Puerto no válido: ${2:-}"; shift ;;
    --no-open) OPEN=0 ;;
    -t|--tipo) SCAN_TYPES="${2:-}"; [[ "$SCAN_TYPES" =~ ^[a-zA-Záó,+]+$ ]] || die "Tipo no válido: ${2:-} (usa web, api, movil o todo)"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Opción desconocida: $1 (usa --help)" ;;
  esac
  shift
done

command -v python3 >/dev/null || die "Se necesita python3."

# ── Servidor ────────────────────────────────────────────────
free_port() {
  python3 - "$1" <<'EOF'
import socket, sys
start = int(sys.argv[1])
for p in range(start, start + 50):
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", p)); print(p); break
        except OSError:
            pass
else:
    sys.exit(1)
EOF
}

# Servidor estático con MIME correcto para .wasm y sin caché (para ver los cambios al momento)
# `exec` hace que el PID del proceso en segundo plano sea el propio servidor,
# así `kill $SERVER_PID` lo detiene de verdad.
run_server() {
  exec python3 - "$ROOT" "$PORT" <<'EOF'
import functools, http.server, sys
root, port = sys.argv[1], int(sys.argv[2])
class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map,
                      ".wasm": "application/wasm", ".webmanifest": "application/manifest+json",
                      ".js": "text/javascript", ".mjs": "text/javascript"}
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()
    def log_message(self, fmt, *args):
        if args and str(args[1]).startswith(("4", "5")):
            sys.stderr.write("  %s %s\n" % (args[1], args[0]))
http.server.ThreadingHTTPServer(("127.0.0.1", port), functools.partial(Handler, directory=root)).serve_forever()
EOF
}

start_background() {
  run_server &
  SERVER_PID=$!
  trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT
  for _ in $(seq 1 50); do
    curl -fs -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null && return 0
    sleep 0.1
  done
  die "El servidor no arrancó en el puerto $PORT."
}

pick_port() {
  local wanted="$PORT"
  PORT="$(free_port "$PORT")" || die "No hay puertos libres a partir de $wanted."
  [[ "$PORT" == "$wanted" ]] || echo "${Y}El puerto $wanted está ocupado; uso el $PORT.${N}"
}

# ── Entorno de pruebas (Playwright + Chromium) ──────────────
ensure_venv() {
  if [[ ! -x "$VENV/bin/python" ]] || ! "$VENV/bin/python" -c "import playwright" 2>/dev/null; then
    info "Preparando entorno de pruebas en .venv (solo la primera vez, descarga ~130 MB)…"
    python3 -m venv "$VENV" || die "No se pudo crear el entorno virtual (¿falta python3-venv?)."
    "$VENV/bin/pip" install -q --upgrade pip
    "$VENV/bin/pip" install -q playwright
  fi
  "$VENV/bin/python" -m playwright install chromium >/dev/null 2>&1 \
    || die "No se pudo instalar Chromium. Prueba: $VENV/bin/python -m playwright install --with-deps chromium"
}

# ── Comprobación rápida ─────────────────────────────────────
check_files() {
  command -v curl >/dev/null || die "Se necesita curl para la comprobación."
  info "Comprobando que la aplicación se sirve correctamente (http://127.0.0.1:$PORT)"
  local f code type
  for f in index.html manifest.webmanifest sw.js css/styles.css \
           js/app.js js/worker.js js/engine.js js/scanner.js js/rules.js js/owasp.js js/github.js js/local.js js/deps.js js/charts.js js/suppress.js js/explain.js js/sarif.js js/history.js \
           wasm/engine.wasm icons/icon.svg icons/icon-192.png icons/icon-512.png; do
    read -r code type < <(curl -s -o /dev/null -w '%{http_code} %{content_type}\n' "http://127.0.0.1:$PORT/$f")
    if [[ "$code" == "200" ]]; then ok "$f ${D}($type)${N}"; else fail "$f → HTTP $code"; fi
  done

  # Cabecera mágica del binario WebAssembly: 00 61 73 6d
  if [[ "$(head -c4 "$ROOT/wasm/engine.wasm" | od -An -tx1 | tr -d ' \n')" == "0061736d" ]]; then
    ok "wasm/engine.wasm es un módulo WebAssembly válido"
  else
    fail "wasm/engine.wasm no parece un módulo WebAssembly"
  fi
  # El manifiesto es JSON válido y tiene lo que pide una PWA instalable
  if python3 -c "import json,sys; m=json.load(open(sys.argv[1])); assert m['name'] and m['start_url'] and m['display']=='standalone' and any(i['sizes']=='512x512' for i in m['icons'])" "$ROOT/manifest.webmanifest" 2>/dev/null; then
    ok "manifest.webmanifest válido para instalar la PWA"
  else
    fail "manifest.webmanifest incompleto o mal formado"
  fi
  # Todos los archivos que precachea el service worker existen
  local missing
  missing=$(grep -oE "'[^']+\.(html|js|css|wasm|svg|png|webmanifest)'" "$ROOT/sw.js" | tr -d "'" | while read -r p; do [[ -f "$ROOT/$p" ]] || echo "$p"; done)
  if [[ -z "$missing" ]]; then ok "sw.js: todos los archivos precacheados existen"; else fail "sw.js referencia archivos inexistentes: $missing"; fi
}

# ── Análisis real desde la terminal ─────────────────────────
scan_repo() {
  info "Analizando $SCAN_TARGET en Chromium sin interfaz…"
  "$VENV/bin/python" - "$PORT" "$SCAN_TARGET" "$SCAN_TYPES" <<'EOF'
import sys
from urllib.parse import urlencode
from playwright.sync_api import sync_playwright
port, target, types = sys.argv[1], sys.argv[2], sys.argv[3]
with sync_playwright() as p:
    b = p.chromium.launch()
    page = b.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    # ?repo=…&tipo=… arranca el análisis; sin tipo, la app lo detecta por los archivos
    page.goto(f"http://127.0.0.1:{port}/?" + urlencode({"repo": target, **({"tipo": types} if types else {})}))
    page.wait_for_selector("#view-report:not([hidden]), #view-error:not([hidden])", timeout=300000)
    if page.is_visible("#view-error"):
        print("  ✘ " + page.inner_text("#error-title")); print("    " + page.inner_text("#error-hint"))
        sys.exit(1)
    r = page.evaluate("JSON.parse(localStorage.getItem('rs-last'))")
    s, m = r["summary"], r["meta"]
    verdict = {"pass": "Sin vulnerabilidades graves", "warn": "Revisar antes de publicar", "fail": "No apto todavía"}[s["verdict"]]
    print(f"  Repositorio : {m['target']} ({m.get('branch','')} @ {m.get('sha','')[:7]})")
    labels = {"web": "Web", "api": "API", "mobile": "Móvil"}
    print(f"  Tipo        : {' + '.join(labels[t] for t in m.get('types') or [])}" + (" (detectado)" if m.get("typesAuto") else ""))
    print(f"  Archivos    : {m['scannedFiles']} analizados de {m['totalFiles']} · {m['deps']} librerías · motor {m['engine']} · {m['durationMs']/1000:.1f} s")
    print(f"  Puntuación  : {s['score']}/100 (nota {s['grade']}) — {verdict}")
    print("  Hallazgos   : " + " · ".join(f"{k} {v}" for k, v in s["bySev"].items()))
    if r.get("suppressed"):
        print(f"  Ignorados   : {len(r['suppressed'])} (reposhield-ignore / .reposhield.json)")
    if r.get("aside"):
        print(f"  Aparte      : {len(r['aside'])} en pruebas, ejemplos y documentación (no cuentan en la nota)")
    seen = set()
    for f in r["findings"]:
        if f["rule"] == "dep-vulnerable" or f["rule"] in seen or f["sev"] not in ("critical", "high"):
            continue
        seen.add(f["rule"])
        where = f"{f['file']}:{f['line']}" if f.get("line") else (f.get("file") or "proyecto")
        print(f"    [{f['sev']:>8}] {f['cat']} {f['title']} — {where}")
    for e in errors:
        print("  ✘ Error de JavaScript: " + e)
    b.close()
    sys.exit(1 if errors else 0)
EOF
}

# ── Comandos ────────────────────────────────────────────────
case "$CMD" in
  serve)
    pick_port
    URL="http://127.0.0.1:$PORT/"
    info "RepoShield disponible en ${G}$URL${N}"
    echo "  Pruebas de reglas en el navegador: ${URL}tests/index.html"
    echo "  ${D}Ctrl+C para parar${N}"
    if [[ "$OPEN" == 1 ]]; then
      if command -v xdg-open >/dev/null; then (sleep 1; xdg-open "$URL" >/dev/null 2>&1) &
      elif command -v open >/dev/null; then (sleep 1; open "$URL") &
      fi
    fi
    run_server
    ;;
  check)
    pick_port; start_background; check_files
    ;;
  test)
    pick_port; start_background; check_files
    ensure_venv
    info "Ejecutando pruebas de reglas en Chromium…"
    if "$VENV/bin/python" "$ROOT/tests/run_browser_tests.py" | sed 's/^/  /'; then ok "Pruebas de reglas superadas"; else fail "Hay pruebas de reglas fallidas"; fi
    info "Ejecutando pruebas de interfaz y PDF en Chromium…"
    if "$VENV/bin/python" "$ROOT/tests/run_ui_tests.py" | sed 's/^/  /'; then ok "Pruebas de interfaz superadas"; else fail "Hay pruebas de interfaz fallidas"; fi
    info "Ejecutando pruebas de seguridad de la app de escritorio (Electron)…"
    if python3 -I "$ROOT/tests/run_desktop_tests.py" | sed 's/^/  /'; then ok "Pruebas de escritorio superadas"; else fail "Hay pruebas de escritorio fallidas"; fi
    ;;
  scan)
    pick_port; start_background; ensure_venv
    scan_repo || FAILED=1
    ;;
esac

echo
if [[ "$FAILED" == 0 ]]; then echo "${G}${B}Todo correcto.${N}"; else echo "${R}${B}Hay errores (ver arriba).${N}"; exit 1; fi
