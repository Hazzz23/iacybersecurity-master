"""Mapa estatico software/version -> CVE (educativo)."""
from attacks.cve_map import extract_tokens, match_cves


def test_extract_tokens_parses_server_header():
    toks = extract_tokens("Apache/2.4.49 (Unix) OpenSSL/3.0.1 PHP/8.1.2")
    pairs = {(s.lower(), v) for s, v in toks}
    assert ("apache", "2.4.49") in pairs
    assert ("openssl", "3.0.1") in pairs
    assert ("php", "8.1.2") in pairs


def test_apache_2449_maps_to_path_traversal_cve():
    out = match_cves("Apache/2.4.49 (Unix)")
    cves = {c["cve"] for c in out}
    assert "CVE-2021-41773" in cves


def test_apache_2450_maps_to_rce_cve():
    out = match_cves("Apache/2.4.50")
    assert any(c["cve"] == "CVE-2021-42013" for c in out)


def test_apache_patched_version_has_no_cve():
    assert match_cves("Apache/2.4.58") == []


def test_nginx_range_match_and_miss():
    assert any(c["cve"] == "CVE-2021-23017"
               for c in match_cves("nginx/1.18.0"))
    assert match_cves("nginx/1.21.0") == []   # max_excl: no afectado


def test_unknown_software_returns_empty():
    assert match_cves("CoolServer/9.9.9") == []
    assert match_cves("") == []
    assert match_cves(None) == []


def test_results_sorted_by_cvss_desc():
    out = match_cves("Apache/2.4.50 OpenSSL/3.0.1")
    cvss = [c["cvss"] for c in out]
    assert cvss == sorted(cvss, reverse=True)


def test_multiple_headers_accepted():
    out = match_cves("nginx/1.18.0", "PHP/8.1.2")
    sw = {c["software"].lower() for c in out}
    assert "nginx" in sw and "php" in sw
