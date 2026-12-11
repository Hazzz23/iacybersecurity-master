"""Motor de ataques contra el CMS vulnerable."""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import requests
from requests.adapters import HTTPAdapter

try:
    from urllib3.util.retry import Retry
except ImportError:
    Retry = None

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False

from lab import target_policy
from lab.catalog import CATALOG, KEYS, SEVERITY_WEIGHT, Vulnerability

log = logging.getLogger("cybersec.attacker")


@dataclass
class AttackResult:
    success: bool
    key: str
    attack_type: str
    target_url: str
    payload: str
    response_snippet: str
    severity: str
    description: str
    timestamp: str
    target_file: str = "cms/app.py"
    vulnerable_code: str = ""
    fixed_code: str = ""
    duration_ms: int = 0
    request_count: int = 0
    cwe: str = ""
    owasp: str = ""
    endpoint: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    error: str = ""
    # Confianza del hallazgo: "high" = evidencia inequívoca (acceso real,
    # token ejecutado), "medium" = señal fuerte pero indirecta (time-based
    # blind, divergencia boolean). Reduce el peso de FP residuales. Campo
    # nuevo al final por compat (dataclass con defaults).
    confidence: str = "high"

    def to_dict(self) -> dict:
        return asdict(self)


VULN_CATALOG: Dict[str, dict] = {
    v.key: {"name": v.name, "sev": v.severity, "owasp": v.owasp,
            "cwe": v.cwe, "endpoint": v.endpoint}
    for v in CATALOG.values()
}


def _now() -> str:
    return datetime.now().isoformat()


def _build_session(fast: bool = False) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": "CyberSec-CMS-Lab/2.0 (Educational)"})
    if Retry is not None:
        # fast: sin reintentos (los e2e no deben colgarse en backoff
        # cuando el reloader de Flask reinicia el worker).
        retry = Retry(
            total=0 if fast else 2,
            backoff_factor=0.0 if fast else 0.2,
            status_forcelist=() if fast else (502, 503, 504),
            allowed_methods=frozenset(["GET", "POST"]),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        s.mount("http://", adapter)
        s.mount("https://", adapter)
    return s


def _setup_file_logger() -> logging.Logger:
    """Logger con archivo logs/attacker_YYYYMMDD.log con formato estructurado."""
    base = Path(__file__).resolve().parent.parent
    logs_dir = base / "logs"
    logs_dir.mkdir(exist_ok=True)
    f = logs_dir / f"attacker_{datetime.now().strftime('%Y%m%d')}.log"
    h = logging.FileHandler(f, encoding="utf-8")
    h.setFormatter(logging.Formatter(
        "%(asctime)s  %(levelname)-7s  %(message)s",
        datefmt="%H:%M:%S"))
    fl = logging.getLogger("cybersec.attacker.file")
    fl.setLevel(logging.INFO)
    if not fl.handlers:
        fl.addHandler(h)
    fl.propagate = False
    return fl


class CMSAttacker:
    DEFAULT_TIMEOUT = 6.0

    def __init__(
        self,
        base_url: str = "http://localhost:5000",
        target_file: str = "cms/app.py",
        timeout: float = DEFAULT_TIMEOUT,
        progress_cb: Optional[Callable[[str, str], None]] = None,
        fast: bool = False,
        parallel: bool = True,
    ):
        # normalize: localhost -> 127.0.0.1. En Windows el primero
        # resuelve a ::1 y cuesta ~2 s por peticion (ver target_policy).
        self.base_url = target_policy.normalize(base_url).rstrip("/")
        # RNF-02 / R-04: los 12 vectores solo corren contra el objetivo
        # incluido en el paquete. La comprobacion vive aqui y no solo en
        # el dashboard, para que importar el modulo no la salte.
        target_policy.check_lab_target(self.base_url)
        self.target_file = target_file
        # fast: para e2e/CI. Recorta payloads, timeout corto, sin retries
        # ni sleeps. El corpus completo (evasiones) es para demo manual.
        self.fast = fast
        self.timeout = 2.5 if fast else timeout
        self.progress_cb = progress_cb
        self.parallel = parallel      # paraleliza vectores SHARED_SESSION=False
        # En modo fast solo se prueban los primeros N payloads por vector
        # (suficiente para disparar; el resto son refuerzos de evasion).
        self.max_payloads = 4 if fast else None
        self.session = _build_session(fast=fast)
        self.results: List[AttackResult] = []
        self._req_count = 0
        self._t0 = 0.0
        self._file_log = _setup_file_logger()

    def payloads(self, key: str) -> list:
        """Payloads del catalogo para `key`, recortados en modo fast."""
        pl = list(CATALOG[key].payloads) if key in CATALOG else []
        if self.max_payloads is not None:
            return pl[: self.max_payloads]
        return pl

    def _emit(self, level: str, msg: str):
        log.log(getattr(logging, level.upper(), logging.INFO), msg)
        self._file_log.log(getattr(logging, level.upper(), logging.INFO), msg)
        if self.progress_cb:
            try:
                self.progress_cb(level, msg)
            except Exception:
                pass

    def _start_clock(self):
        self._req_count = 0
        self._t0 = time.time()

    def _elapsed_ms(self) -> int:
        return int((time.time() - self._t0) * 1000)

    def _get(self, url: str, **kw) -> Optional[requests.Response]:
        kw.setdefault("timeout", self.timeout)
        try:
            self._req_count += 1
            return self.session.get(url, **kw)
        except requests.RequestException as e:
            self._emit("debug", f"GET {url} -> {e}")
            return None

    def _post(self, url: str, **kw) -> Optional[requests.Response]:
        kw.setdefault("timeout", self.timeout)
        try:
            self._req_count += 1
            return self.session.post(url, **kw)
        except requests.RequestException as e:
            self._emit("debug", f"POST {url} -> {e}")
            return None

    def _ok(self, key: str, target_url: str, payload, snippet: str,
            description: str, evidence: Optional[dict] = None,
            confidence: str = "high") -> AttackResult:
        v: Vulnerability = CATALOG[key]
        return AttackResult(
            success=True, key=key, attack_type=v.name, severity=v.severity,
            owasp=v.owasp, cwe=v.cwe, endpoint=v.endpoint,
            target_url=target_url, payload=str(payload),
            response_snippet=(snippet or "")[:400],
            description=description, timestamp=_now(),
            target_file=self.target_file,
            duration_ms=self._elapsed_ms(),
            request_count=self._req_count,
            evidence=evidence or {},
            confidence=confidence,
        )

    def _fail(self, key: str, target_url: str, payload="",
              description: str = "", error: str = "") -> AttackResult:
        v: Vulnerability = CATALOG[key]
        return AttackResult(
            success=False, key=key, attack_type=v.name, severity=v.severity,
            owasp=v.owasp, cwe=v.cwe, endpoint=v.endpoint,
            target_url=target_url, payload=str(payload), response_snippet="",
            description=description or f"No se logro {v.name}",
            timestamp=_now(), target_file=self.target_file,
            duration_ms=self._elapsed_ms(),
            request_count=self._req_count, error=error,
        )

    def _is_admin_accessible(self) -> bool:
        r = self._get(f"{self.base_url}/admin", allow_redirects=False)
        if not r:
            return False
        if r.status_code == 200 and "login" not in (r.url or "").lower():
            return True
        if r.status_code == 200 and ("dashboard" in r.text.lower()
                                     or "panel admin" in r.text.lower()):
            return True
        return False

    def _reset_session(self):
        self.session.cookies.clear()

    def _login_as(self, username: str, password: str) -> bool:
        self._reset_session()
        r = self._post(f"{self.base_url}/login",
                       data={"username": username, "password": password})
        return r is not None and r.status_code in (200, 302)

    def _has_csrf_token(self, html: str) -> bool:
        if HAS_BS4:
            try:
                soup = BeautifulSoup(html, "html.parser")
                for inp in soup.find_all("input", {"type": "hidden"}):
                    name = (inp.get("name") or "").lower()
                    if "csrf" in name or "csrfmiddlewaretoken" in name:
                        if (inp.get("value") or "").strip():
                            return True
                for meta in soup.find_all("meta"):
                    name = (meta.get("name") or "").lower()
                    if "csrf-token" in name or "csrf_token" in name:
                        if (meta.get("content") or "").strip():
                            return True
                return False
            except Exception:
                pass
        return any(k in html for k in ("csrf_token", "csrfmiddlewaretoken",
                                        "X-CSRF-Token", "csrf-token"))

    def run_all_attacks(self) -> List[AttackResult]:
        from attacks.vectors import VECTORS

        self._emit("info", f"target {self.base_url}")
        self.results = []

        # Particionar por SHARED_SESSION
        shared = []
        parallel_keys = []
        for key in KEYS:
            mod = VECTORS[key]
            if getattr(mod, "SHARED_SESSION", True):
                shared.append(key)
            else:
                parallel_keys.append(key)

        # Vectores SHARED van en serie con ESTE attacker (comparten session)
        for key in shared:
            self._run_one(key)
            if not self.fast:
                time.sleep(0.05)

        # Vectores no-SHARED se paralelizan con sub-attackers (sesion propia)
        if self.parallel and parallel_keys:
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = {
                    pool.submit(self._run_isolated, key): key
                    for key in parallel_keys
                }
                for fut in as_completed(futures):
                    key = futures[fut]
                    try:
                        result = fut.result()
                    except Exception as e:
                        result = self._fail(key, self.base_url,
                                            description=f"Excepcion: {e}",
                                            error=str(e))
                    self._record(key, result)
        else:
            for key in parallel_keys:
                self._run_one(key)

        # Reordenar por orden de KEYS para output determinista
        order = {k: i for i, k in enumerate(KEYS)}
        self.results.sort(key=lambda r: order.get(r.key, 99))

        wins = len([r for r in self.results if r.success])
        self._emit("info",
                   f"hits {wins}/{len(self.results)} "
                   f"posture {self.security_posture_score():.0f}/100")
        return self.results

    def _run_one(self, key: str):
        from attacks.vectors import VECTORS
        try:
            result = VECTORS[key].run(self)
        except Exception as e:
            result = self._fail(key, self.base_url,
                                description=f"Excepcion: {e}",
                                error=str(e))
        self._record(key, result)

    def _run_isolated(self, key: str) -> AttackResult:
        """Crea un attacker auxiliar con session propia (para paralelo)."""
        from attacks.vectors import VECTORS
        aux = CMSAttacker(self.base_url, target_file=self.target_file,
                          timeout=self.timeout, fast=self.fast,
                          parallel=False)
        return VECTORS[key].run(aux)

    def _record(self, key: str, result: AttackResult):
        self.results.append(result)
        status = "hit" if result.success else "miss"
        self._emit("info",
                   f"  {status:<4} {result.attack_type:<32} "
                   f"{result.severity:<8} {result.duration_ms:>5}ms "
                   f"{result.request_count:>3}req")

    def run_attack_by_name(self, name: str) -> Optional[AttackResult]:
        from attacks.vectors import VECTORS
        mod = VECTORS.get(name.lower())
        if not mod:
            return None
        return mod.run(self)

    def get_summary(self) -> Dict:
        successful = [r for r in self.results if r.success]
        return {
            "total_attacks": len(self.results),
            "successful": len(successful),
            "failed": len(self.results) - len(successful),
            "by_severity": {
                sev: len([r for r in successful if r.severity == sev])
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            },
            "attack_types": [r.attack_type for r in successful],
            "total_duration_ms": sum(r.duration_ms for r in self.results),
            "total_requests": sum(r.request_count for r in self.results),
            "posture_score": self.security_posture_score(),
        }

    def security_posture_score(self,
                                ignored_keys: Optional[set] = None) -> float:
        """Score 0-100. `ignored_keys` excluye hits del calculo (overrides)."""
        if not self.results:
            return 100.0
        max_penalty = sum(SEVERITY_WEIGHT.get(v.severity, 0)
                          for v in CATALOG.values())
        ignored = ignored_keys or set()
        actual = sum(SEVERITY_WEIGHT.get(r.severity, 0)
                     for r in self.results
                     if r.success and r.key not in ignored)
        if max_penalty == 0:
            return 100.0
        return max(0.0, 100.0 - (actual / max_penalty) * 100.0)

    # Sonda de vida: un target recien arrancado (o el servidor de dev
    # tras un reload) puede tardar en contestar la primera peticion. Un
    # unico intento con timeout corto lo reportaba como caido, tanto en
    # el dashboard como en los e2e.
    HEALTH_TIMEOUT = 6.0
    HEALTH_ATTEMPTS = 3

    def health_check(self) -> Dict[str, Any]:
        endpoints = [("/", 200), ("/login", 200), ("/api/users", None),
                     ("/admin", None), ("/search", 200)]
        timeout = max(self.timeout, self.HEALTH_TIMEOUT)
        result = {"target": self.base_url, "alive": False,
                  "latency_ms": None, "endpoints": {}, "errors": []}
        for attempt in range(self.HEALTH_ATTEMPTS):
            try:
                t0 = time.time()
                r = requests.get(self.base_url + "/", timeout=timeout)
                result["alive"] = True
                result["latency_ms"] = int((time.time() - t0) * 1000)
                result["root_status"] = r.status_code
                result["errors"] = []
                break
            except Exception as e:
                result["errors"].append(str(e))
                if attempt < self.HEALTH_ATTEMPTS - 1:
                    time.sleep(0.5 * (attempt + 1))
        if not result["alive"]:
            return result
        for path, expected in endpoints:
            try:
                r = requests.get(self.base_url + path, timeout=timeout,
                                 allow_redirects=False)
                ok = (expected is None) or (r.status_code == expected)
                result["endpoints"][path] = {
                    "status": r.status_code, "ok": ok,
                    "size": len(r.content),
                }
            except Exception as e:
                result["endpoints"][path] = {"error": str(e), "ok": False}
        return result

    # Recon basico para target generico
    def recon(self, deep: bool = True) -> Dict[str, Any]:
        """Recon completo del target. Delega al motor potente
        `attacks.recon.run_recon` (fingerprint, cabeceras, dir-busting,
        archivos sensibles, WAF, CORS, score de exposicion).

        Mantiene las claves legacy (`server`, `technology`,
        `endpoints_found`) para compatibilidad con codigo viejo.
        """
        from attacks.recon import run_recon
        rep = run_recon(self.base_url,
                        timeout=2.5 if self.fast else 5.0,
                        deep=deep and not self.fast).to_dict()
        rep["endpoints_found"] = [
            {"path": p["path"], "status": p["status"]}
            for p in rep.get("paths_found", [])
        ]
        return rep


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    a = CMSAttacker("http://localhost:5000")
    health = a.health_check()
    print(f"alive={health['alive']} latency={health.get('latency_ms')}ms")
    if not health["alive"]:
        raise SystemExit(1)
    a.run_all_attacks()
    s = a.get_summary()
    print(f"hits {s['successful']}/{s['total_attacks']}  "
          f"posture {s['posture_score']:.1f}/100")
