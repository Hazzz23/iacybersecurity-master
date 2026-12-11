"""Persistencia SQLite del laboratorio.

Tablas:
    runs(id, ts, target, total, hits, posture, duration_ms, summary_json)
    hits(id, run_id, attack_type, severity, owasp, cwe, payload, evidence_json)
    patches(id, ts, vuln_name, file_path, success, before, after)
    baselines(id, ts, target, posture, label)
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent
DB_DIR = BASE_DIR / "database"
DB_PATH = DB_DIR / "lab_history.db"


def _ensure_dir():
    DB_DIR.mkdir(parents=True, exist_ok=True)


@contextmanager
def _conn():
    _ensure_dir()
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    """Crea las tablas si no existen."""
    with _conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS runs (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            ts           TEXT NOT NULL,
            target       TEXT NOT NULL,
            total        INTEGER NOT NULL,
            hits         INTEGER NOT NULL,
            posture      REAL NOT NULL,
            duration_ms  INTEGER NOT NULL DEFAULT 0,
            summary_json TEXT
        );

        CREATE TABLE IF NOT EXISTS hits (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id        INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            attack_key    TEXT,
            attack_type   TEXT NOT NULL,
            severity      TEXT NOT NULL,
            owasp         TEXT,
            cwe           TEXT,
            payload       TEXT,
            evidence_json TEXT
        );

        CREATE TABLE IF NOT EXISTS patches (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          TEXT NOT NULL,
            vuln_name   TEXT NOT NULL,
            file_path   TEXT NOT NULL,
            success     INTEGER NOT NULL,
            before      TEXT,
            after       TEXT,
            -- Trazabilidad de la incidencia (RF-05 / RNF-07): que
            -- escenario se parcheo, si el fix lo produjo el modelo o el
            -- catalogo de respaldo, donde quedo el respaldo del archivo
            -- y si la re-verificacion confirmo la mitigacion (RF-07).
            attack_key  TEXT,
            owasp       TEXT,
            cvss        REAL,
            source      TEXT,
            backup_path TEXT,
            verified    INTEGER
        );

        CREATE TABLE IF NOT EXISTS baselines (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            ts      TEXT NOT NULL,
            target  TEXT NOT NULL,
            posture REAL NOT NULL,
            label   TEXT
        );

        CREATE TABLE IF NOT EXISTS hit_overrides (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          TEXT NOT NULL,
            target      TEXT NOT NULL,
            attack_key  TEXT NOT NULL,
            status      TEXT NOT NULL,
            reason      TEXT,
            UNIQUE(target, attack_key)
        );

        CREATE INDEX IF NOT EXISTS idx_runs_ts ON runs(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target);
        CREATE INDEX IF NOT EXISTS idx_hits_run ON hits(run_id);
        CREATE INDEX IF NOT EXISTS idx_overrides ON hit_overrides(target, attack_key);
        """)
        # Migracion: agregar attack_key si no existia (DBs viejas)
        cols = [r[1] for r in c.execute("PRAGMA table_info(hits)").fetchall()]
        if "attack_key" not in cols:
            c.execute("ALTER TABLE hits ADD COLUMN attack_key TEXT")

        # Migracion: columnas de trazabilidad en patches (DBs viejas)
        pcols = [r[1]
                 for r in c.execute("PRAGMA table_info(patches)").fetchall()]
        for col, decl in (("attack_key", "TEXT"), ("owasp", "TEXT"),
                          ("cvss", "REAL"), ("source", "TEXT"),
                          ("backup_path", "TEXT"), ("verified", "INTEGER")):
            if col not in pcols:
                c.execute(f"ALTER TABLE patches ADD COLUMN {col} {decl}")


def _serialize_evidence(ev: Any) -> str:
    try:
        return json.dumps(ev or {}, default=str)
    except Exception:
        return "{}"


# ============================================================
# RUNS
# ============================================================
def save_run(target: str, results: Iterable[Any],
             summary: Dict[str, Any]) -> int:
    """Guarda una corrida con sus hits."""
    init_db()
    results_list = list(results)
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO runs(ts, target, total, hits, posture, "
            "duration_ms, summary_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (datetime.now().isoformat(),
             target,
             summary.get("total_attacks", len(results_list)),
             summary.get("successful", 0),
             float(summary.get("posture_score", 100.0)),
             int(summary.get("total_duration_ms", 0)),
             json.dumps(summary, default=str)),
        )
        run_id = cur.lastrowid
        for r in results_list:
            if not getattr(r, "success", False):
                continue
            ev = getattr(r, "evidence", {}) or {}
            c.execute(
                "INSERT INTO hits(run_id, attack_key, attack_type, severity, "
                "owasp, cwe, payload, evidence_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id,
                 getattr(r, "key", ""),
                 getattr(r, "attack_type", "?"),
                 getattr(r, "severity", "MEDIUM"),
                 getattr(r, "owasp", ""),
                 getattr(r, "cwe", ""),
                 getattr(r, "payload", ""),
                 _serialize_evidence(ev)),
            )
        return run_id


def save_single_attack(target: str, result: Any) -> int:
    """Guarda un unico AttackResult como una corrida de tamano 1."""
    summary = {
        "total_attacks": 1,
        "successful": 1 if getattr(result, "success", False) else 0,
        "posture_score": 100.0,
        "total_duration_ms": int(getattr(result, "duration_ms", 0)),
        "by_severity": {sev: 0 for sev in
                        ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
        "single_attack": True,
    }
    if getattr(result, "success", False):
        sev = getattr(result, "severity", "MEDIUM")
        summary["by_severity"][sev] = 1
    return save_run(target, [result], summary)


def list_runs(target: Optional[str] = None, limit: int = 50) -> List[Dict]:
    init_db()
    with _conn() as c:
        if target:
            rows = c.execute(
                "SELECT * FROM runs WHERE target = ? ORDER BY ts DESC LIMIT ?",
                (target, limit),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM runs ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]


def get_run(run_id: int) -> Optional[Dict]:
    init_db()
    with _conn() as c:
        run = c.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if not run:
            return None
        hits = c.execute(
            "SELECT * FROM hits WHERE run_id = ? ORDER BY id", (run_id,)
        ).fetchall()
        return {**dict(run), "hits": [dict(h) for h in hits]}


def posture_evolution(target: str, limit: int = 30) -> List[Dict]:
    """Lista cronologica (asc) de posture-scores para graficar."""
    init_db()
    with _conn() as c:
        rows = c.execute(
            "SELECT id, ts, posture, hits, total FROM runs "
            "WHERE target = ? ORDER BY ts ASC LIMIT ?",
            (target, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def delete_run(run_id: int):
    init_db()
    with _conn() as c:
        c.execute("DELETE FROM runs WHERE id = ?", (run_id,))


# ============================================================
# PATCHES
# ============================================================
def save_patch(vuln_name: str, file_path: str, success: bool,
               before: str = "", after: str = "",
               attack_key: str = "", owasp: str = "",
               cvss: Optional[float] = None, source: str = "",
               backup_path: str = "",
               verified: Optional[bool] = None) -> int:
    """Registra una incidencia de parcheo.

    Los campos de trazabilidad (RF-05) son opcionales para no romper a
    quien ya llamaba con la firma corta. `verified` queda en NULL hasta
    que la re-verificacion posterior al parche (RF-07) reporta si el
    ataque dejo de funcionar; entonces se cierra con
    `update_patch_verification`.
    """
    init_db()
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO patches(ts, vuln_name, file_path, success, "
            "before, after, attack_key, owasp, cvss, source, "
            "backup_path, verified) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (datetime.now().isoformat(), vuln_name, file_path,
             1 if success else 0, before, after,
             attack_key or None, owasp or None, cvss,
             source or None, backup_path or None,
             None if verified is None else (1 if verified else 0)),
        )
        return cur.lastrowid


def update_patch_verification(patch_id: int, closed: bool) -> bool:
    """Cierra el ciclo: guarda si el re-ataque confirmo la mitigacion.

    Sin esto, el resultado de RF-07 se mostraba en pantalla y se perdia,
    de modo que la bitacora no permitia auditar que se mitigo de verdad.
    """
    init_db()
    with _conn() as c:
        cur = c.execute("UPDATE patches SET verified = ? WHERE id = ?",
                        (1 if closed else 0, patch_id))
        return cur.rowcount > 0


def mitigation_rate(target_file: str = "") -> Dict[str, Any]:
    """Tasa de mitigacion sobre los parches ya verificados (OE-6).

    Solo cuenta parches aplicados con exito y re-verificados: un parche
    sin verificar no puede contarse ni a favor ni en contra.
    """
    init_db()
    sql = ("SELECT verified, COUNT(*) AS n FROM patches "
           "WHERE success = 1 AND verified IS NOT NULL")
    params: List[Any] = []
    if target_file:
        sql += " AND file_path = ?"
        params.append(target_file)
    sql += " GROUP BY verified"
    with _conn() as c:
        rows = {int(r["verified"]): int(r["n"])
                for r in c.execute(sql, params).fetchall()}
    closed = rows.get(1, 0)
    still_open = rows.get(0, 0)
    total = closed + still_open
    return {"verified": total, "mitigated": closed,
            "still_vulnerable": still_open,
            "rate": (closed / total) if total else 0.0}


def list_patches(limit: int = 50) -> List[Dict]:
    init_db()
    with _conn() as c:
        rows = c.execute(
            "SELECT * FROM patches ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


# ============================================================
# BASELINES
# ============================================================
def save_baseline(target: str, posture: float, label: str = "") -> int:
    init_db()
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO baselines(ts, target, posture, label) "
            "VALUES (?, ?, ?, ?)",
            (datetime.now().isoformat(), target, float(posture), label),
        )
        return cur.lastrowid


def list_baselines(target: Optional[str] = None) -> List[Dict]:
    init_db()
    with _conn() as c:
        if target:
            rows = c.execute(
                "SELECT * FROM baselines WHERE target = ? ORDER BY ts DESC",
                (target,)
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM baselines ORDER BY ts DESC"
            ).fetchall()
        return [dict(r) for r in rows]


# ============================================================
# STATS GLOBALES
# ============================================================
def global_stats() -> Dict[str, Any]:
    init_db()
    with _conn() as c:
        runs = c.execute("SELECT COUNT(*) AS n, "
                         "AVG(posture) AS avg_p, "
                         "MIN(posture) AS min_p, "
                         "MAX(posture) AS max_p "
                         "FROM runs").fetchone()
        hits = c.execute("SELECT COUNT(*) AS n FROM hits").fetchone()
        patches = c.execute("SELECT COUNT(*) AS n, "
                            "SUM(success) AS ok "
                            "FROM patches").fetchone()
        by_sev = c.execute("SELECT severity, COUNT(*) AS n FROM hits "
                           "GROUP BY severity").fetchall()
        return {
            "total_runs": runs["n"] if runs else 0,
            "avg_posture": runs["avg_p"] if runs else None,
            "min_posture": runs["min_p"] if runs else None,
            "max_posture": runs["max_p"] if runs else None,
            "total_hits": hits["n"] if hits else 0,
            "total_patches": patches["n"] if patches else 0,
            "patches_ok": patches["ok"] if patches and patches["ok"] else 0,
            "hits_by_severity": {r["severity"]: r["n"] for r in by_sev},
        }


def reset_db():
    """Borra el archivo de DB (uso en tests / boton nuke en dashboard)."""
    if DB_PATH.exists():
        DB_PATH.unlink()


# ============================================================
# HIT OVERRIDES (wontfix / falso positivo / aceptado)
# ============================================================
VALID_OVERRIDE_STATES = ("wontfix", "false_positive", "accepted")


def set_override(target: str, attack_key: str, status: str,
                 reason: str = "") -> int:
    if status not in VALID_OVERRIDE_STATES:
        raise ValueError(f"status invalido: {status}")
    init_db()
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO hit_overrides(ts, target, attack_key, status, reason) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(target, attack_key) DO UPDATE SET "
            "ts=excluded.ts, status=excluded.status, reason=excluded.reason",
            (datetime.now().isoformat(), target, attack_key, status, reason),
        )
        return cur.lastrowid


def clear_override(target: str, attack_key: str):
    init_db()
    with _conn() as c:
        c.execute("DELETE FROM hit_overrides WHERE target=? AND attack_key=?",
                  (target, attack_key))


def list_overrides(target: Optional[str] = None) -> List[Dict]:
    init_db()
    with _conn() as c:
        if target:
            rows = c.execute(
                "SELECT * FROM hit_overrides WHERE target=? "
                "ORDER BY ts DESC", (target,)).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM hit_overrides ORDER BY ts DESC").fetchall()
        return [dict(r) for r in rows]


def get_overrides_map(target: str) -> Dict[str, Dict]:
    """Retorna {attack_key: {status, reason, ts}} para un target."""
    return {o["attack_key"]: o for o in list_overrides(target)}


# ============================================================
# DIFF DE RUNS
# ============================================================
def diff_runs(run_a_id: int, run_b_id: int) -> Dict[str, Any]:
    """Compara dos corridas. Devuelve hits ganados/perdidos/comunes."""
    a = get_run(run_a_id)
    b = get_run(run_b_id)
    if not a or not b:
        return {"error": "una de las corridas no existe"}

    keys_a = {h.get("attack_key") or h["attack_type"]: h
              for h in a.get("hits", [])}
    keys_b = {h.get("attack_key") or h["attack_type"]: h
              for h in b.get("hits", [])}

    fixed = sorted(set(keys_a) - set(keys_b))   # estaban en A, no en B
    new = sorted(set(keys_b) - set(keys_a))     # nuevos en B
    persisted = sorted(set(keys_a) & set(keys_b))

    return {
        "a": a, "b": b,
        "fixed": [keys_a[k] for k in fixed],
        "new": [keys_b[k] for k in new],
        "persisted": [{"a": keys_a[k], "b": keys_b[k]} for k in persisted],
        "delta_posture": b["posture"] - a["posture"],
        "delta_hits": len(keys_b) - len(keys_a),
    }


if __name__ == "__main__":
    init_db()
    print(f"DB: {DB_PATH}")
    print(global_stats())
