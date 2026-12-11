"""verify_patch_closes: cierra el lazo atacar->parchear->reverificar.

Sin servidor real: se mockea CMSAttacker para devolver un AttackResult
de éxito (vuln abierta) o de fallo (parche efectivo).
"""
from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from attacks.cms_attacker import AttackResult


def _result(success):
    return AttackResult(
        success=success, key="sql", attack_type="SQLi", target_url="u",
        payload="p", response_snippet="", severity="CRITICAL",
        description="d", timestamp="t",
    )


class _FakeAttacker:
    """Reemplaza a CMSAttacker; devuelve un resultado predefinido."""
    _next = None

    def __init__(self, *a, **kw):
        pass

    def run_attack_by_name(self, key):
        return _FakeAttacker._next


def _patch_attacker(monkeypatch, result):
    import attacks.cms_attacker as mod
    _FakeAttacker._next = result
    monkeypatch.setattr(mod, "CMSAttacker", _FakeAttacker)


def test_verify_reports_closed_when_attack_fails(monkeypatch):
    _patch_attacker(monkeypatch, _result(success=False))
    out = LLMSecurityAnalyzer(api_key=None).verify_patch_closes(
        "sql", "http://localhost:5000", wait_reload=0)
    assert out["closed"] is True
    assert out["still_vulnerable"] is False
    assert out["result"]["success"] is False


def test_verify_reports_open_when_attack_succeeds(monkeypatch):
    _patch_attacker(monkeypatch, _result(success=True))
    out = LLMSecurityAnalyzer(api_key=None).verify_patch_closes(
        "sql", "http://localhost:5000", wait_reload=0)
    assert out["closed"] is False
    assert out["still_vulnerable"] is True


def test_verify_handles_missing_vector(monkeypatch):
    _patch_attacker(monkeypatch, None)
    out = LLMSecurityAnalyzer(api_key=None).verify_patch_closes(
        "noexiste", "http://localhost:5000", wait_reload=0)
    assert out["closed"] is False
    assert out["still_vulnerable"] is False
    assert out["result"] is None
