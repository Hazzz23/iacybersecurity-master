"""Pytest fixtures comunes."""
import sys
from pathlib import Path

# Permitir import del proyecto sin instalarlo
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402  (debe ir tras ajustar sys.path)


@pytest.fixture
def tmp_db(tmp_path, monkeypatch):
    """Redirige la DB del lab a un tmp_path."""
    from lab import persistence as P
    monkeypatch.setattr(P, "DB_DIR", tmp_path)
    monkeypatch.setattr(P, "DB_PATH", tmp_path / "lab_history.db")
    P.init_db()
    return P
