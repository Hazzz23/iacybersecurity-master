"""Los fixes del catalogo deben poder aplicarse con `apply_patch`.

Regresion: `apply_patch` validaba el fragmento con `ast.parse` aislado.
Los fixes son bloques indentados que viven dentro de una funcion —y
algunos abren un bloque que se cierra fuera del fragmento—, asi que 22
de los 24 se rechazaban y el boton "Aplicar parche" del dashboard no
servia para casi ningun escenario. Quien valida es el archivo completo.
"""
import ast
import shutil

import pytest

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from lab import snapshots
from lab.catalog import KEYS, patch_for

TARGETS = ("cms", "kirby")


@pytest.fixture
def target_copy(tmp_path, request):
    """Copia del app.py real del target, para parchear sin tocarlo."""
    src = snapshots.TARGETS[request.param]
    dst = tmp_path / f"{request.param}_app.py"
    shutil.copy2(src, dst)
    return dst


@pytest.mark.parametrize("target_copy", TARGETS, indirect=True)
@pytest.mark.parametrize("key", KEYS)
def test_catalog_fix_applies_to_real_target(target_copy, key, request):
    target = request.node.callspec.params["target_copy"]
    pattern, fix = patch_for(key, target)
    assert pattern, f"{target}/{key}: sin patron vulnerable"

    before = target_copy.read_text(encoding="utf-8")
    a = LLMSecurityAnalyzer(api_key="")
    ok = a.apply_patch(str(target_copy), pattern, fix)

    assert ok, (f"{target}/{key}: no se aplico -> "
                f"{a.last_patch_report.get('reason')}")
    after = target_copy.read_text(encoding="utf-8")
    assert after != before, f"{target}/{key}: el archivo no cambio"
    ast.parse(after)                      # el archivo sigue compilando
    assert a.last_backup_path, "sin respaldo registrado"


@pytest.mark.parametrize("target_copy", TARGETS, indirect=True)
def test_all_catalog_fixes_apply_in_sequence(target_copy, request):
    """Los 12 fixes seguidos sobre el mismo archivo: el ciclo 12 -> 0."""
    target = request.node.callspec.params["target_copy"]
    a = LLMSecurityAnalyzer(api_key="")
    applied = []
    for key in KEYS:
        pattern, fix = patch_for(key, target)
        if a.apply_patch(str(target_copy), pattern, fix):
            applied.append(key)
    assert applied == list(KEYS), (
        f"{target}: solo se aplicaron {len(applied)}/{len(KEYS)}: "
        f"faltan {sorted(set(KEYS) - set(applied))}")
    ast.parse(target_copy.read_text(encoding="utf-8"))
