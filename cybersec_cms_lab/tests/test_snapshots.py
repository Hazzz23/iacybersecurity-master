"""Snapshots inmutables del codigo vulnerable (RF-11: restaurar el lab).

Se prueba contra archivos temporales, no contra los targets reales, para
no tocar cms/app.py ni tienda_kirby/app.py durante la suite.
"""
import pytest

from lab import snapshots as S

VULN = "def login(u, p):\n    q = \"SELECT * FROM user WHERE u='\" + u + \"'\"\n    return q\n"
PATCHED = "def login(u, p):\n    q = 'SELECT * FROM user WHERE u=?'\n    return q\n"


@pytest.fixture
def fake_target(tmp_path, monkeypatch):
    """Un target de mentira con un solo patron vulnerable conocido."""
    src = tmp_path / "app.py"
    src.write_text(VULN, encoding="utf-8")
    monkeypatch.setitem(S.TARGETS, "fake", src)
    monkeypatch.setattr(
        S, "is_fully_vulnerable",
        lambda target, path=None: "+ u +" in (path or S.TARGETS[target])
        .read_text(encoding="utf-8"))
    return src


def test_creates_pristine_when_missing(fake_target):
    dst = S.ensure_pristine("fake")
    assert dst.exists()
    assert dst.read_text(encoding="utf-8") == VULN
    assert not S.is_patched("fake")


def test_patched_file_is_detected(fake_target):
    S.ensure_pristine("fake")
    fake_target.write_text(PATCHED, encoding="utf-8")
    assert S.is_patched("fake")


def test_restore_brings_back_the_vulnerable_code(fake_target):
    S.ensure_pristine("fake")
    fake_target.write_text(PATCHED, encoding="utf-8")
    assert S.restore("fake")
    assert fake_target.read_text(encoding="utf-8") == VULN
    assert not S.is_patched("fake")


def test_pristine_never_overwritten_by_patched_code(fake_target):
    """La garantia central: un parche no puede contaminar la referencia."""
    S.ensure_pristine("fake")
    fake_target.write_text(PATCHED, encoding="utf-8")
    S.ensure_pristine("fake")          # no debe pisar nada
    assert S._pristine_path("fake").read_text(encoding="utf-8") == VULN


def test_pristine_refreshes_when_target_gains_legit_changes(fake_target):
    """Un cambio legitimo al target sigue siendo vulnerable: se refresca.

    Sin esto el snapshot se queda atras y `is_patched` da True para
    siempre, aunque no haya ningun parche aplicado.
    """
    S.ensure_pristine("fake")
    evolved = VULN + "\ndef nueva_funcion():\n    return 1\n"
    fake_target.write_text(evolved, encoding="utf-8")
    assert S.is_patched("fake")        # difiere del snapshot viejo
    S.ensure_pristine("fake")
    assert S._pristine_path("fake").read_text(encoding="utf-8") == evolved
    assert not S.is_patched("fake")


def test_real_targets_are_in_sync(tmp_path):
    """Los targets reales del repo deben estar en estado vulnerable.

    Si esto falla, alguien dejo un parche aplicado o el snapshot quedo
    desincronizado: en ambos casos el ciclo 12 -> 0 -> 12 no arranca.
    """
    for target in ("cms", "kirby"):
        assert S.TARGETS[target].is_file()
        assert S.is_fully_vulnerable(target), (
            f"{target}: al target le faltan patrones del catalogo "
            f"(codigo parcheado?). Corre el reset del lab.")
