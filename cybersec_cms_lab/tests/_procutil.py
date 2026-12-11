"""Helpers de proceso para los e2e.

La implementacion vive en `lab/procutil.py` porque tambien la usa el
arnes de validacion (`lab/validation.py`). Este modulo solo la reexpone
con el nombre que los tests ya importan.
"""
from lab.procutil import (  # noqa: F401
    free_port,
    kill_process_tree,
    spawn_target,
)

__all__ = ["free_port", "kill_process_tree", "spawn_target"]
