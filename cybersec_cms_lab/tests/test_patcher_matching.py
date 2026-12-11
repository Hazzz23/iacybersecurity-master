"""Tests del aplicador de parches."""
import textwrap
from pathlib import Path

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer


def _write(tmp_path, content):
    f = tmp_path / "target.py"
    f.write_text(content, encoding="utf-8")
    return str(f)


def test_apply_patch_literal(tmp_path):
    src = "def foo():\n    a = 1\n    b = 2\n    return a+b\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code=textwrap.dedent("""\
                           a = 1
                           b = 2"""),
                       fixed_code=textwrap.dedent("""\
                           a = 10
                           b = 20"""))
    # Note: apply_patch hace match con leading-whitespace tolerante
    # pero el match literal exacto no incluye indent. Por eso forzamos
    # via match normalizado (segunda fase del algoritmo).
    assert ok
    content = Path(path).read_text(encoding="utf-8")
    assert "a = 10" in content
    assert "b = 20" in content
    backups = list(Path(tmp_path).glob("target.py.backup.*"))
    assert len(backups) == 1


def test_apply_patch_normalized(tmp_path):
    src = "def foo():\n    a = 1\n    b = 2\n    return a+b\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code="a = 1\n    b = 2",
                       fixed_code="a = 10\nb = 20")
    assert ok
    content = Path(path).read_text(encoding="utf-8")
    assert "a = 10" in content


def test_apply_patch_fails_when_no_match(tmp_path):
    src = "x = 1\ny = 2\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code="totalmente diferente codigo aqui ZZZ",
                       fixed_code="reemplazo = 1")
    assert not ok
    assert Path(path).read_text(encoding="utf-8") == src


def test_apply_patch_rejects_invalid_python(tmp_path):
    """Si el fix no compila, no se escribe."""
    src = "x = 1\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code="x = 1",
                       fixed_code="def broken(:")
    assert not ok
    assert Path(path).read_text(encoding="utf-8") == src


def test_apply_patch_respects_project_root(tmp_path):
    """Si project_root se da, no permite escribir fuera."""
    src = "x = 1\n"
    outside = tmp_path / "outside.py"
    outside.write_text(src, encoding="utf-8")

    project_root = tmp_path / "project"
    project_root.mkdir()
    (project_root / "ok.py").write_text(src, encoding="utf-8")

    a = LLMSecurityAnalyzer(api_key="")
    # Path fuera del project_root debe fallar
    ok = a.apply_patch(str(outside),
                       vulnerable_code="x = 1",
                       fixed_code="x = 2",
                       project_root=str(project_root))
    assert not ok
    # Path dentro funciona
    ok = a.apply_patch(str(project_root / "ok.py"),
                       vulnerable_code="x = 1",
                       fixed_code="x = 2",
                       project_root=str(project_root))
    assert ok


def test_apply_patch_creates_verifiable_backup(tmp_path):
    """Un parche aplicado deja un respaldo con el contenido original."""
    src = "x = 1\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    assert a.apply_patch(path, "x = 1", "x = 2")
    backups = list(Path(tmp_path).glob("target.py.backup.*"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == src
    assert a.last_backup_path == str(backups[0])


def test_apply_patch_no_orphan_backup_when_no_match(tmp_path):
    """Si el parche no se aplica, no queda respaldo huerfano."""
    src = "x = 1\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    assert not a.apply_patch(path, "no encuentra esto", "tampoco_match = 1")
    assert list(Path(tmp_path).glob("target.py.backup.*")) == []
    assert a.last_backup_path == ""
    assert Path(path).read_text(encoding="utf-8") == src


def test_apply_patch_rejects_result_that_breaks_the_file(tmp_path):
    """El fragmento compila solo, pero rompe el archivo completo.

    El fix desindenta el cuerpo y deja el `return` fuera de la funcion:
    ningun candidato produce un archivo valido, asi que no se escribe.
    """
    src = "def foo():\n    a = 1\n    return a\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code="def foo():\n    a = 1\n    return a",
                       fixed_code="def foo():\na = 1\nreturn a")
    assert not ok
    assert Path(path).read_text(encoding="utf-8") == src
    assert list(Path(tmp_path).glob("target.py.backup.*")) == []


def test_apply_patch_rejects_fix_that_drops_the_function(tmp_path):
    """El parche debe conservar la firma de la funcion que interviene."""
    src = "def login(u, p):\n    return u == p\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code="def login(u, p):\n    return u == p",
                       fixed_code="LOGIN_DESHABILITADO = True")
    assert not ok
    assert Path(path).read_text(encoding="utf-8") == src
    assert "login" in a.last_patch_report["reason"]


def test_apply_patch_reports_strategy(tmp_path):
    src = "x = 1\n"
    path = _write(tmp_path, src)
    a = LLMSecurityAnalyzer(api_key="")
    assert a.apply_patch(path, "x = 1", "x = 2")
    assert a.last_patch_report["ok"] is True
    assert a.last_patch_report["strategy"] == "literal"
