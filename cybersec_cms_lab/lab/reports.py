"""Helpers para generar y rotar reportes HTML."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import List

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"


def reports_dir() -> Path:
    REPORTS_DIR.mkdir(exist_ok=True)
    return REPORTS_DIR


def new_report_path(prefix: str = "report") -> Path:
    """Devuelve un path nuevo con timestamp."""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return reports_dir() / f"{prefix}_{ts}.html"


def list_reports() -> List[Path]:
    if not REPORTS_DIR.exists():
        return []
    return sorted(REPORTS_DIR.glob("*.html"),
                  key=lambda p: p.stat().st_mtime, reverse=True)


def rotate(keep_last_n: int = 10) -> int:
    """Mantiene solo los N reportes mas recientes. Retorna cuantos borro."""
    reports = list_reports()
    if len(reports) <= keep_last_n:
        return 0
    deleted = 0
    for p in reports[keep_last_n:]:
        try:
            p.unlink()
            deleted += 1
        except OSError:
            pass
    return deleted


def clear() -> int:
    """Borra todos los reportes."""
    n = 0
    for p in list_reports():
        try:
            p.unlink()
            n += 1
        except OSError:
            pass
    return n
