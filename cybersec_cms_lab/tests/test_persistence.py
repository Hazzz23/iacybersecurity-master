"""Tests de persistencia (SQLite del lab)."""
from types import SimpleNamespace


def _mock_result(success=True, sev="CRITICAL", attack_type="SQL"):
    return SimpleNamespace(
        success=success,
        attack_type=attack_type,
        severity=sev,
        owasp="A03:2021",
        cwe="CWE-89",
        payload="admin'--",
        evidence={"http_status": 200},
    )


def test_save_and_list_runs(tmp_db):
    P = tmp_db
    results = [_mock_result(True, "CRITICAL"), _mock_result(False, "HIGH", "XSS")]
    summary = {"total_attacks": 2, "successful": 1, "posture_score": 75.0,
               "total_duration_ms": 100}
    run_id = P.save_run("http://localhost:5000", results, summary)
    assert run_id > 0

    runs = P.list_runs()
    assert len(runs) == 1
    assert runs[0]["target"] == "http://localhost:5000"
    assert runs[0]["hits"] == 1
    assert runs[0]["total"] == 2

    detail = P.get_run(run_id)
    assert detail is not None
    assert len(detail["hits"]) == 1  # solo el exitoso se guarda en hits


def test_filter_by_target(tmp_db):
    P = tmp_db
    P.save_run("http://localhost:5000",
               [_mock_result(True)],
               {"total_attacks": 1, "successful": 1, "posture_score": 80})
    P.save_run("http://localhost:8000",
               [_mock_result(True)],
               {"total_attacks": 1, "successful": 1, "posture_score": 60})
    only_kirby = P.list_runs(target="http://localhost:8000")
    assert len(only_kirby) == 1
    assert only_kirby[0]["posture"] == 60.0


def test_posture_evolution_chronological(tmp_db):
    P = tmp_db
    for posture in (30.0, 50.0, 80.0):
        P.save_run("http://localhost:5000", [],
                   {"total_attacks": 0, "successful": 0,
                    "posture_score": posture})
    evo = P.posture_evolution("http://localhost:5000")
    assert [r["posture"] for r in evo] == [30.0, 50.0, 80.0]


def test_save_patch_and_baseline(tmp_db):
    P = tmp_db
    pid = P.save_patch("SQL Injection", "/tmp/x.py", True,
                       before="bad", after="good")
    assert pid > 0
    bid = P.save_baseline("http://localhost:5000", 75.0, "pre-fix")
    assert bid > 0

    patches = P.list_patches()
    assert len(patches) == 1
    assert patches[0]["vuln_name"] == "SQL Injection"

    baselines = P.list_baselines("http://localhost:5000")
    assert len(baselines) == 1
    assert baselines[0]["label"] == "pre-fix"


def test_overrides_crud(tmp_db):
    P = tmp_db
    target = "http://localhost:5000"
    bid = P.set_override(target, "sql", "wontfix", "es lab vulnerable")
    assert bid > 0
    overrides = P.list_overrides(target)
    assert len(overrides) == 1
    assert overrides[0]["status"] == "wontfix"

    # upsert: cambiar estado del mismo (target, key)
    P.set_override(target, "sql", "false_positive", "")
    overrides = P.list_overrides(target)
    assert len(overrides) == 1
    assert overrides[0]["status"] == "false_positive"

    # clear
    P.clear_override(target, "sql")
    assert P.list_overrides(target) == []


def test_overrides_invalid_state(tmp_db):
    import pytest
    with pytest.raises(ValueError):
        tmp_db.set_override("http://x", "sql", "invalid_state")


def test_diff_runs(tmp_db):
    P = tmp_db
    r1 = _mock_result(True, "CRITICAL", "SQL")
    r1.key = "sql"
    r2 = _mock_result(True, "HIGH", "XSS")
    r2.key = "xss_stored"
    target = "http://localhost:5000"
    a = P.save_run(target, [r1, r2],
                   {"total_attacks": 2, "successful": 2,
                    "posture_score": 50.0})
    # En B: solo queda XSS, SQL fue parchada
    b = P.save_run(target, [r2],
                   {"total_attacks": 1, "successful": 1,
                    "posture_score": 75.0})
    diff = P.diff_runs(a, b)
    assert "error" not in diff
    assert len(diff["fixed"]) == 1
    assert diff["fixed"][0]["attack_type"] == "SQL"
    assert len(diff["new"]) == 0
    assert len(diff["persisted"]) == 1
    assert diff["delta_posture"] == 25.0


def test_save_single_attack(tmp_db):
    P = tmp_db
    r = _mock_result(True, "CRITICAL")
    r.key = "sql"
    rid = P.save_single_attack("http://localhost:5000", r)
    assert rid > 0
    runs = P.list_runs(target="http://localhost:5000")
    assert len(runs) == 1
    assert runs[0]["total"] == 1
    assert runs[0]["hits"] == 1


def test_global_stats(tmp_db):
    P = tmp_db
    P.save_run("http://localhost:5000",
               [_mock_result(True, "CRITICAL"),
                _mock_result(True, "HIGH")],
               {"total_attacks": 2, "successful": 2, "posture_score": 50})
    P.save_patch("SQL", "/x", True)
    stats = P.global_stats()
    assert stats["total_runs"] == 1
    assert stats["total_hits"] == 2
    assert stats["total_patches"] == 1
    assert stats["patches_ok"] == 1
    assert stats["hits_by_severity"].get("CRITICAL") == 1


def test_patch_records_full_traceability(tmp_db):
    """RF-05: la incidencia guarda escenario, OWASP, CVSS, origen y respaldo."""
    P = tmp_db
    pid = P.save_patch("XSS Almacenado", "cms/app.py", True,
                       before="bad", after="good",
                       attack_key="xss_stored", owasp="A03:2021 - Injection",
                       cvss=7.4, source="ai",
                       backup_path="cms/app.py.backup.20260101_000000")
    row = P.list_patches()[0]
    assert row["id"] == pid
    assert row["attack_key"] == "xss_stored"
    assert row["owasp"] == "A03:2021 - Injection"
    assert row["cvss"] == 7.4
    assert row["source"] == "ai"
    assert row["backup_path"].endswith("20260101_000000")
    # Sin verificar todavia: ni mitigado ni no mitigado.
    assert row["verified"] is None


def test_update_patch_verification(tmp_db):
    """RF-07: el veredicto del re-ataque se persiste."""
    P = tmp_db
    pid = P.save_patch("SQLi", "cms/app.py", True, attack_key="sql")
    assert P.update_patch_verification(pid, True)
    assert P.list_patches()[0]["verified"] == 1
    assert P.update_patch_verification(pid, False)
    assert P.list_patches()[0]["verified"] == 0
    assert not P.update_patch_verification(9999, True)


def test_mitigation_rate_ignores_unverified(tmp_db):
    """OE-6: un parche sin verificar no cuenta ni a favor ni en contra."""
    P = tmp_db
    a = P.save_patch("SQLi", "cms/app.py", True, attack_key="sql")
    b = P.save_patch("XSS", "cms/app.py", True, attack_key="xss_stored")
    P.save_patch("IDOR", "cms/app.py", True, attack_key="idor")  # sin verificar
    P.save_patch("RCE", "cms/app.py", False, attack_key="rce")   # no aplicado
    P.update_patch_verification(a, True)
    P.update_patch_verification(b, False)

    m = P.mitigation_rate()
    assert m["verified"] == 2
    assert m["mitigated"] == 1
    assert m["still_vulnerable"] == 1
    assert m["rate"] == 0.5


def test_mitigation_rate_empty(tmp_db):
    assert tmp_db.mitigation_rate() == {
        "verified": 0, "mitigated": 0, "still_vulnerable": 0, "rate": 0.0}
