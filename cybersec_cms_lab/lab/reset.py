"""Reset del laboratorio: vuelve el codigo a vulnerable y limpia datos.

Flujo:
  1. restaurar cms/app.py y tienda_kirby/app.py desde su .pristine
     (el auto-reloader de Flask debug recarga el codigo vulnerable)
  2. POST /lab/reset a cada target vivo (limpia DB + uploads + re-seed)

Asi, tras parchear y demostrar el cierre, un solo boton deja todo listo
para volver a atacar.
"""
from __future__ import annotations

import time
from typing import Any, Dict

import requests

from lab import snapshots

# 127.0.0.1 y no localhost: en Windows el segundo resuelve primero a ::1
# y cuesta ~2 s por peticion (ver lab.target_policy).
_TARGET_URLS = {
    "cms":   "http://127.0.0.1:5000",
    "kirby": "http://127.0.0.1:8000",
}


def reset_lab(targets=("cms", "kirby"),
              wait_reload: float = 2.5) -> Dict[str, Any]:
    """Restaura codigo + datos. Devuelve un reporte por target."""
    report: Dict[str, Any] = {"restored": {}, "data_reset": {}, "errors": []}

    # 1) restaurar codigo fuente desde pristine
    for t in targets:
        try:
            if snapshots.has_pristine(t):
                ok = snapshots.restore(t)
                report["restored"][t] = ok
            else:
                report["restored"][t] = False
                report["errors"].append(f"{t}: sin .pristine")
        except Exception as e:
            report["restored"][t] = False
            report["errors"].append(f"{t} restore: {e}")

    # 2) esperar a que el reloader de Flask recargue el codigo vulnerable
    if any(report["restored"].values()):
        time.sleep(wait_reload)

    # 3) limpiar datos via endpoint /lab/reset de cada target vivo
    for t in targets:
        url = _TARGET_URLS.get(t)
        if not url:
            continue
        try:
            r = requests.post(f"{url}/lab/reset", timeout=5)
            report["data_reset"][t] = (r.status_code == 200)
        except requests.RequestException as e:
            report["data_reset"][t] = False
            report["errors"].append(f"{t} /lab/reset: {e}")

    report["ok"] = (all(report["restored"].get(t, False) for t in targets)
                    and not report["errors"])
    return report
