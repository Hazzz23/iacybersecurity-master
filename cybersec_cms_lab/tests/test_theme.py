"""Reglas del tema que ya costaron caro una vez.

`infinite` y `animation` global en `.stMarkdown` causaban lag por
repaint en cada rerun de Streamlit (ver CLAUDE.md). Estos tests las
fijan para que un rediseno futuro no las reintroduzca sin querer.
"""
import re
from pathlib import Path

import pytest

CSS_PATH = Path(__file__).resolve().parent.parent / "dashboard" / "theme.css"
CSS = CSS_PATH.read_text(encoding="utf-8")


def _strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)


BODY = _strip_comments(CSS)


def test_no_infinite_animations():
    """Una animacion perpetua repinta para siempre y calienta el equipo."""
    assert "infinite" not in BODY, (
        "animacion infinita en theme.css: usa un numero de ciclos")


def test_no_global_animation_on_stmarkdown():
    """Animar .stMarkdown dispara decenas de animaciones por rerun."""
    for m in re.finditer(r"\.stMarkdown[^{]*\{([^}]*)\}", BODY):
        assert "animation" not in m.group(1), (
            "animation global en .stMarkdown: causaba lag por repaint")


def test_reduced_motion_is_respected():
    assert "prefers-reduced-motion" in BODY
    block = BODY[BODY.index("prefers-reduced-motion"):]
    block = block[:block.index("}", block.index("{", block.index("{") + 1))]
    assert "animation-duration" in block
    assert "transition-duration" in block


def test_every_keyframe_is_used():
    defined = set(re.findall(r"@keyframes\s+([\w-]+)", BODY))
    used = set(re.findall(r"animation:\s*([\w-]+)", BODY))
    unused = defined - used
    assert not unused, f"keyframes definidos y no usados: {sorted(unused)}"


def test_every_animation_references_a_real_keyframe():
    defined = set(re.findall(r"@keyframes\s+([\w-]+)", BODY))
    for name in set(re.findall(r"animation:\s*([\w-]+)", BODY)):
        assert name in defined, f"animation usa '{name}', que no existe"


@pytest.mark.parametrize("token", [
    "--bg", "--bg-elev", "--border", "--txt", "--txt-mid", "--txt-dim",
    "--accent-2", "--success", "--warning", "--danger", "--critical",
    "--ease", "--dur", "--radius",
])
def test_core_tokens_are_defined(token):
    assert re.search(rf"{re.escape(token)}\s*:", BODY), f"falta {token}"


def test_no_neon_palette():
    """CLAUDE.md: cyan #00f0ff, magenta y demas neones quedaron fuera."""
    for banned in ("#00f0ff", "#0ff", "#ff00ff", "#f0f", "#39ff14"):
        assert banned not in BODY.lower(), f"color neon reintroducido: {banned}"


def test_class_names_used_by_python_still_exist():
    """El CSS y el Python comparten estos nombres; renombrar uno rompe
    la UI en silencio, porque el HTML se inyecta como string."""
    for cls in (".app-title", ".app-sub", ".divider", ".card", ".chip",
                ".sev", ".term-box", ".term-content", ".caret",
                ".tab-header", ".led-row", ".led", ".led-txt",
                ".cvss-dial", ".cvss-fill", ".diff-card", ".footer-band",
                ".posture-ring"):
        assert cls in CSS, f"{cls} desaparecio del tema"


def test_material_icon_font_override_is_kept():
    """Sin este bloque los expanders muestran 'arrow_drop_down' crudo."""
    assert "Material Symbols Outlined" in CSS
    assert '[data-baseweb="icon"]' in CSS


def test_css_reloads_when_the_file_changes(tmp_path, monkeypatch):
    """Editar theme.css debe verse sin reiniciar Streamlit.

    `CSS` era una constante de modulo y Streamlit cachea los modulos
    entre reruns, asi que los cambios de diseno no aparecian hasta
    reiniciar el servidor.
    """
    import os
    import time

    from dashboard import theme

    f = tmp_path / "theme.css"
    f.write_text(".a { color: red; }", encoding="utf-8")
    monkeypatch.setattr(theme, "_CSS_FILE", f)
    monkeypatch.setattr(theme, "_cache",
                        {"mtime": None, "css": "<style></style>"})

    assert "color: red" in theme.css()

    f.write_text(".a { color: blue; }", encoding="utf-8")
    os.utime(f, (time.time() + 10, time.time() + 10))
    assert "color: blue" in theme.css()


def test_css_survives_a_missing_file(tmp_path, monkeypatch):
    from dashboard import theme
    monkeypatch.setattr(theme, "_CSS_FILE", tmp_path / "no-existe.css")
    monkeypatch.setattr(theme, "_cache",
                        {"mtime": None, "css": "<style></style>"})
    assert theme.css() == "<style></style>"


def test_app_uses_the_reloading_loader():
    from pathlib import Path
    app = (Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
           ).read_text(encoding="utf-8")
    assert "css()" in app, "app.py debe llamar theme.css(), no la constante"
