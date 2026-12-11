"""Tests para lab/reports.py (rotacion, listado, paths con timestamp)."""
import time

import pytest


@pytest.fixture
def tmp_reports(tmp_path, monkeypatch):
    from lab import reports
    monkeypatch.setattr(reports, "REPORTS_DIR", tmp_path / "reports")
    return reports


def test_reports_dir_creates(tmp_reports):
    d = tmp_reports.reports_dir()
    assert d.is_dir()


def test_new_report_path_unique_and_timestamped(tmp_reports):
    p1 = tmp_reports.new_report_path()
    time.sleep(1.05)
    p2 = tmp_reports.new_report_path()
    assert p1.name != p2.name
    assert p1.suffix == ".html"
    assert "_" in p1.stem


def test_new_report_path_with_prefix(tmp_reports):
    p = tmp_reports.new_report_path(prefix="kirby")
    assert p.name.startswith("kirby_")


def test_list_reports_sorted_by_mtime_desc(tmp_reports):
    d = tmp_reports.reports_dir()
    (d / "old.html").write_text("a")
    time.sleep(0.02)
    (d / "new.html").write_text("b")
    reports = tmp_reports.list_reports()
    assert reports[0].name == "new.html"
    assert reports[1].name == "old.html"


def test_list_reports_empty_when_dir_missing(tmp_path, monkeypatch):
    from lab import reports
    monkeypatch.setattr(reports, "REPORTS_DIR", tmp_path / "nope")
    assert reports.list_reports() == []


def test_rotate_keeps_last_n(tmp_reports):
    d = tmp_reports.reports_dir()
    for i in range(7):
        (d / f"r{i}.html").write_text("x")
        time.sleep(0.01)
    deleted = tmp_reports.rotate(keep_last_n=3)
    assert deleted == 4
    remaining = tmp_reports.list_reports()
    assert len(remaining) == 3


def test_rotate_noop_when_within_limit(tmp_reports):
    d = tmp_reports.reports_dir()
    for i in range(2):
        (d / f"r{i}.html").write_text("x")
    deleted = tmp_reports.rotate(keep_last_n=5)
    assert deleted == 0


def test_clear_removes_all(tmp_reports):
    d = tmp_reports.reports_dir()
    for i in range(4):
        (d / f"r{i}.html").write_text("x")
    n = tmp_reports.clear()
    assert n == 4
    assert tmp_reports.list_reports() == []
