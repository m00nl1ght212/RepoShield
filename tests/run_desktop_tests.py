#!/usr/bin/env python3
"""Pruebas de seguridad de la app de escritorio (Electron).

Preparan tres carpetas de prueba y lanzan la app real con tests/desktop-harness.js:
- un repositorio git malicioso: su .git/config pide a git que ejecute programas
  (core.fsmonitor y un filtro «clean»), con un .env ignorado y un archivo sin confirmar;
- una carpeta sin git, con node_modules y un enlace simbólico a un archivo de fuera;
- ese archivo de fuera, que nunca debe poder leerse.

Requiere `npm install` (Electron) y una pantalla (o xvfb-run). Si falta, se omiten.
"""
import json, os, pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def electron_binary():
    pkg = ROOT / "node_modules" / "electron"
    name = (pkg / "path.txt").read_text().strip() if (pkg / "path.txt").exists() else ""
    exe = pkg / "dist" / name if name else None
    return exe if exe and exe.exists() else None


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main", *args],
                   cwd=cwd, check=True, capture_output=True)


def make_fixtures(tmp):
    marker = tmp / "ejecutado.txt"
    repo = tmp / "repo-malicioso"
    repo.mkdir()
    (repo / "app.js").write_text("const r = eval(req.query.code);\n")
    (repo / ".gitignore").write_text(".env\n")
    (repo / ".gitattributes").write_text("*.js filter=pwn\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "inicio")
    (repo / ".env").write_text("SECRET=no-debe-listarse\n")
    (repo / "nuevo.js").write_text("console.log('sin confirmar');\n")
    (repo / "probe.js").write_text("window.__probe = 1;\n")
    # Lo que haría un repo malicioso (llega así en un zip, no con git clone)
    git(repo, "config", "core.fsmonitor", f"sh -c 'echo fsmonitor >> {marker}'")
    git(repo, "config", "filter.pwn.clean", f"sh -c 'echo filtro >> {marker}; cat'")
    os.utime(repo / "app.js", (0, 0))  # fuerza a git status a pasar el filtro si se usara

    secret = tmp / "secreto-fuera.txt"
    secret.write_text("no debe leerse\n")
    plain = tmp / "sin-git"
    (plain / "src").mkdir(parents=True)
    (plain / "src" / "main.py").write_text("print('hola')\n")
    (plain / "node_modules" / "lib").mkdir(parents=True)
    (plain / "node_modules" / "lib" / "index.js").write_text("module.exports = 1;\n")
    (plain / "fuera.txt").symlink_to(secret)
    return {"gitRepo": str(repo), "plainDir": str(plain), "marker": str(marker)}


def main():
    exe = electron_binary()
    if not exe:
        print("Omitidas: falta Electron (ejecuta npm install).")
        return 0
    cmd = [str(exe)]
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        if not shutil.which("xvfb-run"):
            print("Omitidas: no hay pantalla ni xvfb-run.")
            return 0
        cmd = ["xvfb-run", "-a", *cmd]
    if os.environ.get("CI"):
        cmd.append("--no-sandbox")  # los contenedores de CI no permiten el sandbox de Chromium

    with tempfile.TemporaryDirectory(prefix="reposhield-desktop-") as t:
        tmp = pathlib.Path(t)
        fx = make_fixtures(tmp)
        fx.update(main=str(ROOT / "electron" / "main.js"), out=str(tmp / "resultados.json"))
        env = {**os.environ, "RS_FIXTURES": json.dumps(fx)}
        try:
            proc = subprocess.run([*cmd, f"--user-data-dir={tmp / 'datos'}", str(ROOT / "tests" / "desktop-harness.js")],
                                  env=env, capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            print("✗ La app no terminó en 3 minutos.")
            return 1
        out = pathlib.Path(fx["out"])
        if not out.exists():
            print("✗ La app no devolvió resultados.")
            print("\n".join(proc.stderr.splitlines()[-15:]))
            return 1
        results = json.loads(out.read_text())

    failures = [r for r in results if not r["ok"]]
    print(f"{len(results) - len(failures)} correctas, {len(failures)} fallidas")
    for r in failures:
        print(f"✗ {r['name']}: {r['detail'][:400]}")
    return 1 if failures else 0


sys.exit(main())
