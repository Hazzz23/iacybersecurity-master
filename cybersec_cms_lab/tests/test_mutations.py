"""Motor de evasion: cada transformacion contra el filtro que la motiva."""
import pytest

from attacks.mutations import PROFILES, TRANSFORMS, mutate, mutate_all


def test_original_payload_is_not_returned():
    """Quien llama ya probo el literal; repetirlo gasta una peticion."""
    p = "' OR 1=1--"
    assert p not in mutate(p, "sql")


def test_no_duplicates():
    variants = mutate("<script>alert(1)</script>", "xss")
    assert len(variants) == len(set(variants))


def test_sql_comment_defeats_space_based_blacklist():
    """Un filtro que busca 'UNION SELECT' literal no ve UNION/**/SELECT."""
    out = TRANSFORMS["sql_comment"]("' UNION SELECT 1--")
    assert "UNION/**/SELECT" in out
    assert "UNION SELECT" not in out


def test_case_toggle_defeats_lowercase_blacklist():
    out = TRANSFORMS["case_toggle"]("' UNION SELECT 1--")
    assert "UNION" not in out and "union" not in out
    assert out.lower() == "' union select 1--"


def test_html_entity_defeats_tag_blacklist():
    """El filtro busca '<script'; el navegador decodifica entidades."""
    out = TRANSFORMS["html_entity"]("<script>alert(1)</script>")
    assert "<script" not in out
    assert "&#60;" in out


def test_double_url_encode_survives_one_decode():
    once = TRANSFORMS["url_encode"]("../etc/passwd")
    twice = TRANSFORMS["double_url_encode"]("../etc/passwd")
    assert twice != once
    from urllib.parse import unquote
    assert unquote(twice) == once


def test_path_dots_defeat_single_pass_stripping():
    """Un filtro que borra '../' una vez deja '../' al colapsar '....//'."""
    out = TRANSFORMS["path_dots"]("../../etc/passwd")
    assert out == "....//....//etc/passwd"
    assert out.replace("../", "") != ""


def test_transforms_are_noops_when_not_applicable():
    """Aplicar una transformacion de SQL a un payload sin espacios no
    debe inventar una variante inutil."""
    assert TRANSFORMS["sql_comment"]("abc") == "abc"
    assert TRANSFORMS["path_dots"]("abc") == "abc"


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_every_profile_produces_variants(profile):
    variants = mutate("' UNION SELECT ../etc/passwd <script>", profile)
    assert variants, f"perfil {profile} no genero variantes"
    assert all(isinstance(v, str) and v for v in variants)


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_profiles_reference_real_transforms(profile):
    for name in PROFILES[profile]:
        assert name in TRANSFORMS, f"{profile} referencia '{name}' inexistente"


def test_limit_caps_the_request_budget():
    assert len(mutate("' OR 1=1--", "sql", limit=2)) == 2


def test_mutate_all_dedupes_across_payloads():
    out = mutate_all(["abc", "abc"], "generic")
    assert len(out) == len(set(out))


def test_mutations_never_produce_empty_payloads():
    for profile in PROFILES:
        for v in mutate("' OR 1=1--", profile):
            assert v.strip()
