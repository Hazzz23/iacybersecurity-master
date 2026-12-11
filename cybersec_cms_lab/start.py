"""Lanzador del laboratorio.

Uso:
    python start.py              CMS + Kirby + Dashboard
    python start.py --check      verificar puertos
    python start.py --demo       solo correr ataques
    python start.py --self-test  smoke-test del proyecto
    python start.py --clean      borrar uploads, DB del CMS y lab history
    python start.py --no-kirby   sin tienda Kirby
    python start.py --no-browser no abrir navegador
    python start.py --ci         modo headless

Ctrl+C apaga todo limpiamente.
"""
from __future__ import annotations

import argparse
import atexit
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(exist_ok=True)

CMS_PATH = BASE_DIR / "cms" / "app.py"
KIRBY_PATH = PROJECT_ROOT / "tienda_kirby" / "app.py"
DASHBOARD_PATH = BASE_DIR / "dashboard" / "app.py"

CMS_PORT, KIRBY_PORT, DASH_PORT = 5000, 8000, 8501
IS_WIN = os.name == "nt"
_PROCS: list = []
_DOWN = False


# Paleta neutra (256-color)
DIM  = "\033[38;5;244m"
TXT  = "\033[38;5;253m"
ACC  = "\033[38;5;250m"
OK   = "\033[38;5;108m"
WARN = "\033[38;5;180m"
ERR  = "\033[38;5;174m"
INFO = "\033[38;5;110m"
BOLD = "\033[1m"
E    = "\033[0m"

if IS_WIN:
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleMode(
            ctypes.windll.kernel32.GetStdHandle(-11), 7)
    except Exception:
        DIM = TXT = ACC = OK = WARN = ERR = INFO = BOLD = E = ""


def _line(char="-", n=64):
    print(f"{DIM}{char * n}{E}")


def banner():
    print()
    art = (
        "   _____      _               _____           ",
        "  / ____|    | |             / ____|          ",
        " | |    _   _| |__   ___ _ _| (___   ___  ___ ",
        " | |   | | | | '_ \\ / _ \\ '__\\___ \\ / _ \\/ __|",
        " | |___| |_| | |_) |  __/ |  ____) |  __/ (__ ",
        "  \\_____\\__, |_.__/ \\___|_| |_____/ \\___|\\___|",
        "        __/ |                                 ",
        "       |___/         CMS Lab  /  v2.0         ",
    )
    for line in art:
        print(f"  {ACC}{line}{E}")
    print()
    print(f"  {DIM}vulnerable cms  ·  attack engine  ·  ai patcher{E}")
    print(f"  {DIM}educational use only  ·  localhost{E}")
    _line()
    print()


def port_open(host, port, t=1.0):
    try:
        with socket.create_connection((host, port), timeout=t):
            return True
    except (OSError, socket.timeout):
        return False


def wait_port(host, port, name, timeout=30):
    s = time.time()
    frames = ["[*   ]", "[**  ]", "[*** ]", "[****]",
              "[ ***]", "[  **]", "[   *]", "[    ]"]
    label = f"  {DIM}listening on{E} {TXT}{name:<12}{E} {DIM}:{port}{E}  "
    print(label + frames[0], end="", flush=True)
    i = 1
    while time.time() - s < timeout:
        if port_open(host, port):
            elapsed = time.time() - s
            sys.stdout.write("\r" + " " * (len(label) + 12) + "\r")
            print(f"  {OK}[ ok ]{E} {TXT}{name:<12}{E} "
                  f"{DIM}:{port}{E}  {DIM}({elapsed:.1f}s){E}")
            return True
        sys.stdout.write("\b" * 6 + frames[i % len(frames)])
        sys.stdout.flush()
        i += 1
        time.sleep(0.18)
    sys.stdout.write("\r" + " " * (len(label) + 12) + "\r")
    print(f"  {ERR}[fail]{E} {TXT}{name:<12}{E} {DIM}:{port}{E}  "
          f"{ERR}timeout{E}")
    return False


def _try_import(m):
    try:
        __import__(m)
        return True
    except ImportError:
        return False


def deps():
    req = {"flask": "flask", "flask_sqlalchemy": "flask-sqlalchemy",
           "streamlit": "streamlit", "requests": "requests",
           "plotly": "plotly"}
    miss = [p for m, p in req.items() if not _try_import(m)]
    if miss:
        print(f"  {WARN}faltantes:{E} {', '.join(miss)}")
        print(f"  {DIM}instalando...{E}")
        rf = BASE_DIR / "requirements.txt"
        cmd = [sys.executable, "-m", "pip", "install", "-q"]
        cmd += (["-r", str(rf)] if rf.exists() else miss)
        try:
            subprocess.run(cmd, check=True)
        except subprocess.CalledProcessError:
            print(f"  {ERR}pip fallo{E}. ejecuta: pip install -r {rf}")
            sys.exit(1)
    print(f"  {OK}>{E} dependencias ok")


def spawn(cmd, cwd, name, label):
    log = LOGS_DIR / f"{name}.log"
    f = open(log, "w", encoding="utf-8", errors="replace")
    f.write(f"=== {label} ===\ncmd: {' '.join(cmd)}\ncwd: {cwd}\n"
            f"start: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
    f.flush()
    env = {**os.environ,
           "PYTHONUNBUFFERED": "1",
           "PYTHONIOENCODING": "utf-8",
           "PYTHONUTF8": "1"}
    kw = dict(cwd=str(cwd), stdout=f, stderr=subprocess.STDOUT, env=env)
    if IS_WIN:
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["preexec_fn"] = os.setsid
    p = subprocess.Popen(cmd, **kw)
    p._lf = f
    p._lp = log
    p._lbl = label
    _PROCS.append(p)
    print(f"  {DIM}>{E} {TXT}{label:<22}{E} "
          f"{DIM}pid={p.pid}  log={log.name}{E}")
    return p


def shutdown():
    global _DOWN
    if _DOWN or not _PROCS:
        return
    _DOWN = True
    print()
    _line()
    print(f"  {DIM}cerrando servicios...{E}")
    for p in reversed(_PROCS):
        if p.poll() is not None:
            continue
        lbl = getattr(p, "_lbl", f"PID {p.pid}")
        try:
            if IS_WIN:
                p.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            try:
                p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)
            print(f"  {OK}>{E} {lbl} detenido")
        except Exception as e:
            print(f"  {ERR}!{E} {lbl}: {e}")
        finally:
            lf = getattr(p, "_lf", None)
            if lf:
                try:
                    lf.close()
                except Exception:
                    pass


atexit.register(shutdown)


def install_signals():
    def _h(s, f):
        shutdown()
        sys.exit(0)
    signal.signal(signal.SIGINT, _h)
    if not IS_WIN:
        signal.signal(signal.SIGTERM, _h)


def start_cms():
    if port_open("localhost", CMS_PORT):
        print(f"  {WARN}!{E} puerto {CMS_PORT} ocupado, omito CMS")
        return None
    spawn([sys.executable, str(CMS_PATH)], BASE_DIR, "cms", "CMS Flask")
    if not wait_port("localhost", CMS_PORT, "CMS", timeout=20):
        print(f"  {ERR}!{E} CMS no levanto. Ver {LOGS_DIR/'cms.log'}")
        return None


def start_kirby():
    if not KIRBY_PATH.exists():
        print(f"  {DIM}-{E} tienda kirby no presente, omito")
        return None
    if port_open("localhost", KIRBY_PORT):
        print(f"  {WARN}!{E} puerto {KIRBY_PORT} ocupado, omito Kirby")
        return None
    spawn([sys.executable, str(KIRBY_PATH)], KIRBY_PATH.parent,
          "kirby", "Kirby store")
    if not wait_port("localhost", KIRBY_PORT, "Kirby", timeout=20):
        print(f"  {ERR}!{E} Kirby no levanto. "
              f"Ver {LOGS_DIR/'kirby.log'}")
        return None


def start_dashboard(open_browser=True):
    print(f"  {DIM}>{E} {TXT}Dashboard{E} {DIM}iniciando...{E}")
    cmd = [sys.executable, "-m", "streamlit", "run", str(DASHBOARD_PATH),
           f"--server.port={DASH_PORT}", "--server.address=0.0.0.0",
           "--browser.gatherUsageStats=false",
           "--server.headless=" + ("false" if open_browser else "true")]
    if open_browser:
        def _opn():
            if wait_port("localhost", DASH_PORT, "Dashboard", 60):
                try:
                    webbrowser.open(f"http://localhost:{DASH_PORT}")
                except Exception:
                    pass
        threading.Thread(target=_opn, daemon=True).start()
    try:
        subprocess.run(cmd, cwd=str(BASE_DIR))
    except KeyboardInterrupt:
        pass


def run_demo(emit_report: bool = False):
    print(f"  {DIM}>{E} corriendo bateria de ataques")
    print()
    sys.path.insert(0, str(BASE_DIR))
    from attacks.cms_attacker import CMSAttacker
    url = f"http://localhost:{CMS_PORT}"
    tf = "cms/app.py"
    if (port_open("localhost", KIRBY_PORT)
            and not port_open("localhost", CMS_PORT)):
        url = f"http://localhost:{KIRBY_PORT}"
        tf = "../tienda_kirby/app.py"
    a = CMSAttacker(url, target_file=tf)
    a.run_all_attacks()
    s = a.get_summary()
    total = s["total_attacks"]
    ok = s["successful"]
    rate = (ok / max(1, total)) * 100
    score = s.get("posture_score", 100)

    print()
    _line()
    print(f"  {BOLD}{TXT}Resumen{E}")
    print()
    rows = [
        ("Total",     f"{total}",                          TXT),
        ("Hits",      f"{ok}  ({rate:.1f}% hit rate)",
         OK if ok else DIM),
        ("Critical",  f"{s['by_severity']['CRITICAL']}",   ERR),
        ("High",      f"{s['by_severity']['HIGH']}",       WARN),
        ("Medium",    f"{s['by_severity']['MEDIUM']}",     DIM),
        ("Duration",  f"{s.get('total_duration_ms', 0)} ms", DIM),
        ("Requests",  f"{s.get('total_requests', 0)}",     DIM),
        ("Posture",   f"{score:.0f} / 100",
         OK if score >= 80 else WARN if score >= 50 else ERR),
    ]
    for label, value, color in rows:
        print(f"  {DIM}{label:<10}{E}  {color}{value}{E}")
    print()
    _line()
    print()

    if emit_report:
        from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
        from lab.reports import new_report_path, rotate
        analyzer = LLMSecurityAnalyzer()
        analyses = []
        for r in a.results:
            if r.success:
                analyses.append(analyzer.analyze_vulnerability(r))
        path = new_report_path()
        analyzer.generate_report(analyses, str(path),
                                  summary=s, attack_results=a.results)
        rotate(keep_last_n=20)
        print(f"  {OK}>{E} reporte: {INFO}{path}{E}")
        print()


def run_bandit():
    """Ejecuta Bandit (SAST estatico) sobre cms/ y tienda_kirby/."""
    print(f"  {BOLD}{TXT}Bandit (SAST estatico){E}")
    print()
    targets = [BASE_DIR / "cms" / "app.py"]
    if KIRBY_PATH.exists():
        targets.append(KIRBY_PATH)
    try:
        import bandit  # noqa: F401
    except ImportError:
        print(f"  {WARN}!{E} bandit no instalado")
        print(f"  {DIM}> pip install bandit{E}")
        sys.exit(1)
    for t in targets:
        print(f"  {DIM}analizando{E} {TXT}{t.name}{E}")
        rc = subprocess.call([sys.executable, "-m", "bandit", "-q",
                              "-f", "txt", "-i", str(t)])
        marker = (f"{OK}clean{E}" if rc == 0
                  else f"{WARN}hallazgos{E}")
        print(f"  {marker}\n")


def check_status():
    print(f"  {BOLD}{TXT}Estado de servicios{E}")
    print()
    services = [
        ("CMS Flask",    CMS_PORT,  "http://localhost:5000"),
        ("Kirby store",  KIRBY_PORT, "http://localhost:8000"),
        ("Dashboard",    DASH_PORT, "http://localhost:8501"),
    ]
    for lbl, port, url in services:
        ok = port_open("localhost", port)
        if ok:
            print(f"  {OK}[ online  ]{E}  {TXT}{lbl:<14}{E}"
                  f"{INFO}{url}{E}")
        else:
            print(f"  {DIM}[ offline ]{E}  {TXT}{lbl:<14}{E}"
                  f"{DIM}{url}{E}")
    print()
    try:
        sys.path.insert(0, str(BASE_DIR))
        from lab import persistence as P
        stats = P.global_stats()
        print(f"  {BOLD}{TXT}Lab stats{E}")
        print()
        avg = (f"{stats['avg_posture']:.0f}/100"
               if stats.get("avg_posture") else "n/a")
        print(f"  {DIM}corridas{E}      {TXT}{stats['total_runs']}{E}")
        print(f"  {DIM}hits totales{E}  {TXT}{stats['total_hits']}{E}")
        print(f"  {DIM}avg posture{E}   {TXT}{avg}{E}")
        print(f"  {DIM}parches ok{E}    "
              f"{TXT}{stats['patches_ok']}/{stats['total_patches']}{E}")
        print()
    except Exception:
        pass


def self_test():
    print(f"  {BOLD}{TXT}Self-test{E}")
    print()
    ok = True

    def _row(status, label, detail=""):
        col = OK if status == "ok" else WARN if status == "warn" else ERR
        marker = ("ok  " if status == "ok"
                  else "warn" if status == "warn" else "fail")
        print(f"  {col}{marker}{E}  {TXT}{label:<32}{E} "
              f"{DIM}{detail}{E}")

    in_venv = (hasattr(sys, "real_prefix")
               or sys.base_prefix != sys.prefix)
    venv_lbl = "venv" if in_venv else "global"
    _row("ok" if in_venv else "warn",
         "Python", f"{sys.version.split()[0]} / {venv_lbl}")

    for p, label in [(CMS_PATH, "cms/app.py"),
                     (DASHBOARD_PATH, "dashboard/app.py"),
                     (BASE_DIR / "attacks" / "cms_attacker.py",
                      "attacks/cms_attacker.py"),
                     (BASE_DIR / "ai_patcher" / "llm_analyzer.py",
                      "ai_patcher/llm_analyzer.py"),
                     (BASE_DIR / "lab" / "persistence.py",
                      "lab/persistence.py"),
                     (BASE_DIR / "lab" / "catalog.py",
                      "lab/catalog.py")]:
        if p.exists():
            _row("ok", label)
        else:
            _row("fail", label, "missing")
            ok = False

    sys.path.insert(0, str(BASE_DIR))
    try:
        from attacks.cms_attacker import CMSAttacker, AttackResult  # noqa
        from ai_patcher.llm_analyzer import LLMSecurityAnalyzer  # noqa
        from lab import persistence as P, exporters as X, catalog  # noqa
        P.init_db()
        assert len(catalog.VULNERABILITIES) == 12
        _row("ok", "imports + lab DB", "12 vulnerabilidades")
    except Exception as e:
        _row("fail", "imports", str(e))
        ok = False

    try:
        import groq  # noqa
        if os.environ.get("GROQ_API_KEY"):
            _row("ok", "Groq + API key")
        else:
            _row("warn", "Groq",
                 "instalado, sin GROQ_API_KEY (fallback local)")
    except ImportError:
        _row("warn", "Groq", "no instalado (fallback local)")

    print()
    if ok:
        print(f"  {OK}>{E} {TXT}self-test ok{E}")
    else:
        print(f"  {ERR}>{E} {TXT}self-test fallo{E}")
    print()
    return ok


def clean_artifacts():
    """Borra DB del CMS, lab history, uploads, reportes y backups."""
    print(f"  {BOLD}{TXT}Limpieza de artefactos{E}")
    print()
    targets = [
        BASE_DIR / "cms" / "database",
        BASE_DIR / "database",
        BASE_DIR / "cms" / "static" / "uploads",
        BASE_DIR / "reports",
        BASE_DIR / "logs",
    ]
    for d in targets:
        if d.exists():
            shutil.rmtree(d)
            print(f"  {OK}>{E} {DIM}borrado:{E} {d}")
        else:
            print(f"  {DIM}-{E} {DIM}ya no existe:{E} {d}")

    # Backups del attacker (cms/app.py.backup.*)
    n = 0
    for backup in BASE_DIR.rglob("*.backup.*"):
        try:
            backup.unlink()
            n += 1
        except Exception:
            pass
    print(f"  {OK}>{E} {DIM}backups eliminados:{E} {n}")

    # __pycache__
    n = 0
    for pyc in BASE_DIR.rglob("__pycache__"):
        try:
            shutil.rmtree(pyc)
            n += 1
        except Exception:
            pass
    print(f"  {OK}>{E} {DIM}__pycache__ eliminados:{E} {n}")
    print()


def launch_all(kirby=True, browser=True):
    install_signals()
    print(f"  {BOLD}{TXT}Iniciando servicios{E}")
    print()
    start_cms()
    if kirby:
        start_kirby()
    print()
    _line()
    print(f"  {BOLD}{TXT}Servicios listos{E}")
    print()
    rows = [
        ("CMS Flask",     f"http://localhost:{CMS_PORT}",
         "Target principal vulnerable"),
    ]
    if kirby and KIRBY_PATH.exists():
        rows.append(("Tienda Kirby", f"http://localhost:{KIRBY_PORT}",
                     "Target alterno (peluches)"))
    rows.append(("Dashboard",     f"http://localhost:{DASH_PORT}",
                 "Streamlit / atacar / parchar"))
    for lbl, url, desc in rows:
        print(f"    {OK}>{E}  {TXT}{lbl:<14}{E} "
              f"{INFO}{url:<26}{E}  {DIM}{desc}{E}")
    print()
    print(f"    {DIM}credenciales lab:{E} {TXT}admin/admin123{E}  "
          f"{TXT}user/password123{E}")
    print(f"    {DIM}Ctrl+C apaga todo{E}")
    print()
    _line()
    print()
    start_dashboard(open_browser=browser)


def main():
    p = argparse.ArgumentParser(description="CyberSec CMS Lab")
    p.add_argument("--check", action="store_true",
                   help="verificar puertos")
    p.add_argument("--demo", action="store_true",
                   help="correr ataques en consola")
    p.add_argument("--self-test", action="store_true",
                   help="smoke-test del proyecto")
    p.add_argument("--clean", action="store_true",
                   help="borrar uploads, DBs, reportes, backups, pycache")
    p.add_argument("--no-kirby", action="store_true",
                   help="omitir tienda Kirby")
    p.add_argument("--no-browser", action="store_true",
                   help="no abrir navegador")
    p.add_argument("--ci", action="store_true",
                   help="modo headless")
    p.add_argument("--report", action="store_true",
                   help="con --demo, genera reporte HTML")
    p.add_argument("--bandit", action="store_true",
                   help="ejecuta Bandit (SAST estatico) sobre cms y kirby")
    a = p.parse_args()

    banner()

    if a.self_test:
        sys.exit(0 if self_test() else 1)

    if a.clean:
        clean_artifacts()
        return

    deps()
    install_signals()

    if a.check:
        check_status()
        return
    if a.bandit:
        run_bandit()
        return
    if a.demo:
        run_demo(emit_report=a.report)
        return
    if a.ci:
        a.no_browser = True
        a.no_kirby = True
    launch_all(kirby=not a.no_kirby, browser=not a.no_browser)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n  {DIM}interrumpido{E}")
    finally:
        shutdown()
