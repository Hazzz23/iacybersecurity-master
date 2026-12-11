"""Lecturas de persistencia cacheadas.

Streamlit re-ejecuta TODO el script en cada interaccion. Sin cache,
cada clic abria SQLite varias veces (list_runs, global_stats, etc).
Estos wrappers cachean por unos segundos; invalidate() limpia tras una
escritura (guardar run, aplicar parche, reset)."""
from __future__ import annotations

import streamlit as st

from lab import persistence as P

_TTL = 8  # segundos: balance frescura / fluidez


@st.cache_data(ttl=_TTL, show_spinner=False)
def list_runs(target=None, limit: int = 50):
    return P.list_runs(target=target, limit=limit)


@st.cache_data(ttl=_TTL, show_spinner=False)
def global_stats():
    return P.global_stats()


@st.cache_data(ttl=_TTL, show_spinner=False)
def list_patches(limit: int = 20):
    return P.list_patches(limit=limit)


@st.cache_data(ttl=_TTL, show_spinner=False)
def posture_evolution(target: str, limit: int = 30):
    return P.posture_evolution(target, limit=limit)


@st.cache_data(ttl=_TTL, show_spinner=False)
def list_baselines(target: str):
    return P.list_baselines(target)


def invalidate() -> None:
    """Limpia todas las lecturas cacheadas. Llamar tras escribir
    (save_run, save_patch, save_baseline, reset)."""
    for fn in (list_runs, global_stats, list_patches,
               posture_evolution, list_baselines):
        try:
            fn.clear()
        except Exception:
            pass
