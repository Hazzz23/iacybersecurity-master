"""Analizador de seguridad usando Groq con fallback local."""
from __future__ import annotations

import ast
import json
import logging
import os
import re
import textwrap
import traceback
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from lab.catalog import CATALOG, DEFAULT_CVSS, Vulnerability, cvss_for

log = logging.getLogger("cybersec.analyzer")

# Formato Groq: gsk_ + 50+ chars alfanumericos
GROQ_API_KEY_RE = re.compile(r"^gsk_[A-Za-z0-9]{40,}$")


def is_valid_groq_key(key: str) -> bool:
    return bool(key and GROQ_API_KEY_RE.match(key))


_VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _clean_severity(value: object, fallback: str = "MEDIUM") -> str:
    """Restringe la severidad al conjunto conocido.

    La ruta con IA toma la severidad de la respuesta del LLM; acotarla
    aqui evita que un valor arbitrario del modelo termine como clase CSS
    o texto sin escapar en el reporte HTML (saneamos nuestro propio
    output, no solo el del target).
    """
    s = str(value or "").strip().upper()
    if s in _VALID_SEVERITIES:
        return s
    fb = str(fallback or "").strip().upper()
    return fb if fb in _VALID_SEVERITIES else "MEDIUM"


try:
    from groq import Groq
    GROQ_AVAILABLE = True
except ImportError:
    GROQ_AVAILABLE = False


@dataclass
class SecurityAnalysis:
    vulnerability_name: str
    severity: str
    cvss_score: float
    explanation: str
    impact: str
    vulnerable_code: str
    fixed_code: str
    mitigation_steps: List[str]
    owasp_category: str
    references: List[str]
    timestamp: str
    cwe: str = ""
    confidence: str = "medium"
    source: str = "ai"            # "ai" | "fallback"
    key: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class LLMSecurityAnalyzer:

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.environ.get("GROQ_API_KEY", "")
        self.client = None
        if GROQ_AVAILABLE and self.api_key:
            if not is_valid_groq_key(self.api_key):
                log.warning("GROQ_API_KEY no parece valida "
                            "(esperado: gsk_<40+ chars>). Usando fallback.")
            else:
                try:
                    self.client = Groq(api_key=self.api_key)
                except Exception as e:
                    log.warning(f"Groq init fallo: {e}")
        self.model = "llama-3.3-70b-versatile"
        self.fallback_model = "llama-3.1-8b-instant"
        # Parametros del prompt especializado (Anexo D del reporte):
        # temperatura baja para acotar el no-determinismo del modelo y
        # dos intentos antes de caer al catalogo de parches predefinidos.
        self.temperature = 0.2
        self.max_attempts = 2
        # Ultimo parche aplicado: ruta del respaldo y detalle, para que
        # el dashboard los persista en la bitacora de auditoria.
        self.last_backup_path = ""
        self.last_patch_report: Dict[str, Any] = {}

    def _call_model(self, prompt: str) -> dict:
        """Una llamada al modelo. Devuelve el JSON ya parseado.

        Pide `response_format=json_object` para que el modelo no envuelva
        el objeto en prosa; si el proveedor no soporta el parametro se
        reintenta sin el, y `_extract_json` sigue cubriendo el caso de
        una respuesta con texto alrededor.
        """
        messages = [
            {"role": "system", "content":
             "Eres un experto en seguridad web. Responde SIEMPRE en "
             "espanol y SOLO con JSON valido, sin texto antes ni despues."},
            {"role": "user", "content": prompt},
        ]
        kwargs = dict(model=self.model, messages=messages,
                      temperature=self.temperature, max_tokens=2000)
        try:
            resp = self.client.chat.completions.create(
                response_format={"type": "json_object"}, **kwargs)
        except TypeError:
            resp = self.client.chat.completions.create(**kwargs)
        except Exception as e:
            if "response_format" not in str(e):
                raise
            resp = self.client.chat.completions.create(**kwargs)
        return json.loads(_extract_json(resp.choices[0].message.content))

    def analyze_vulnerability(self, attack_result) -> SecurityAnalysis:
        if not self.client:
            return self._fallback_analysis(attack_result)

        prompt = self._build_analysis_prompt(attack_result)
        data = None
        for attempt in range(1, max(1, self.max_attempts) + 1):
            try:
                data = self._call_model(prompt)
                break
            except (json.JSONDecodeError, ValueError, TypeError) as e:
                log.warning(f"respuesta no parseable de Groq "
                            f"(intento {attempt}/{self.max_attempts}): {e}")
            except Exception as e:
                log.warning(f"error en Groq "
                            f"(intento {attempt}/{self.max_attempts}): {e}")

        # Tras `max_attempts` sin JSON valido se recurre al catalogo de
        # parches predefinidos (RF-12). `source="fallback"` deja claro en
        # la UI y en el reporte que el parche no lo produjo el modelo.
        if data is None:
            return self._fallback_analysis(attack_result)

        key = getattr(attack_result, "key", "")
        return SecurityAnalysis(
            vulnerability_name=data.get("vulnerability_name",
                                        attack_result.attack_type),
            severity=_clean_severity(data.get("severity"),
                                     getattr(attack_result, "severity",
                                             "MEDIUM")),
            cvss_score=float(data.get("cvss_score",
                                      cvss_for(key, attack_result.severity))),
            explanation=data.get("explanation", ""),
            impact=data.get("impact", ""),
            vulnerable_code=data.get("vulnerable_code",
                                     getattr(attack_result,
                                             "vulnerable_code", "")),
            fixed_code=data.get("fixed_code", ""),
            mitigation_steps=data.get("mitigation_steps", []),
            owasp_category=data.get("owasp_category",
                                    getattr(attack_result, "owasp", "")),
            references=data.get("references", []),
            cwe=data.get("cwe", getattr(attack_result, "cwe", "")),
            confidence="high",
            source="ai",
            key=key,
            timestamp=datetime.now().isoformat(),
        )

    def _build_analysis_prompt(self, attack_result) -> str:
        file_context = ""
        tf = getattr(attack_result, "target_file", None)
        if tf:
            try:
                with open(tf, "r", encoding="utf-8") as f:
                    file_context = (
                        f"\n**CODIGO FUENTE COMPLETO ({tf}):**\n"
                        f"```python\n{f.read()}\n```\n"
                    )
            except Exception as e:
                file_context = f"\n(No se pudo leer {tf}: {e})\n"

        return f"""Analiza la siguiente vulnerabilidad y responde SOLO con JSON.

**ATAQUE:**
- Tipo: {attack_result.attack_type}
- Severidad: {attack_result.severity}
- URL: {attack_result.target_url}
- Payload: {attack_result.payload}
- Evidencia: {attack_result.response_snippet}
{file_context}

**INSTRUCCIONES:**
1. Identifica la vulnerabilidad (OWASP Top 10) y CWE.
2. Calcula CVSS 0-10.
3. Extrae EXACTAMENTE las lineas vulnerables del archivo (subcadena
   exacta, preservando indentacion y saltos de linea).
4. Genera el codigo Python corregido completo y compilable.
5. Lista pasos de mitigacion.

**JSON:**
{{
    "vulnerability_name": "...",
    "severity": "CRITICAL|HIGH|MEDIUM|LOW",
    "cvss_score": 7.5,
    "cwe": "CWE-89",
    "owasp_category": "A03:2021 - Injection",
    "explanation": "...",
    "impact": "...",
    "vulnerable_code": "...",
    "fixed_code": "...",
    "mitigation_steps": ["...", "..."],
    "references": ["https://..."]
}}

Responde SOLO con el JSON, sin texto adicional."""

    def _fallback_analysis(self, attack_result) -> SecurityAnalysis:
        # Si el AttackResult trae key del catalogo, usarla directo.
        # Si no (otros origenes), genericos por severidad.
        key = getattr(attack_result, "key", "") or ""
        if key in CATALOG:
            v: Vulnerability = CATALOG[key]
            # Derivar el target (cms|kirby) del archivo objetivo del ataque
            # y elegir el par (patron, fix) que encaja con ESE codigo.
            from lab.catalog import patch_for, target_kind_from_file
            tf = (getattr(attack_result, "target_file", "")
                  or getattr(attack_result, "target_url", ""))
            tkind = target_kind_from_file(tf)
            pat, fix = patch_for(key, tkind)
            # vulnerable_code: priorizar lo que reporto el ataque; si no,
            # el patron del catalogo para el target correcto.
            vuln_code = (getattr(attack_result, "vulnerable_code", "")
                         or pat)
            return SecurityAnalysis(
                vulnerability_name=v.name,
                severity=v.severity,
                cvss_score=v.cvss,
                explanation=v.explanation,
                impact=v.impact,
                vulnerable_code=vuln_code,
                fixed_code=fix,
                mitigation_steps=list(v.mitigation),
                owasp_category=v.owasp,
                references=list(v.references),
                cwe=v.cwe,
                confidence="medium",
                source="fallback",
                key=key,
                timestamp=datetime.now().isoformat(),
            )

        sev = _clean_severity(getattr(attack_result, "severity", "MEDIUM"))
        return SecurityAnalysis(
            vulnerability_name=getattr(attack_result, "attack_type", "Vulnerabilidad"),
            severity=sev,
            cvss_score=DEFAULT_CVSS.get(sev, 7.0),
            explanation="Vulnerabilidad detectada. Revision manual recomendada.",
            impact="Compromiso potencial del sistema.",
            vulnerable_code=getattr(attack_result, "vulnerable_code", ""),
            fixed_code="# Revisar codigo manualmente\n",
            mitigation_steps=["Revisar codigo y aplicar OWASP Top 10."],
            owasp_category=getattr(attack_result, "owasp", "OWASP Top 10"),
            references=["https://owasp.org/www-project-top-ten/"],
            cwe=getattr(attack_result, "cwe", ""),
            confidence="low",
            source="fallback",
            key="",
            timestamp=datetime.now().isoformat(),
        )

    # Nombres de funcion presentes en un bloque de codigo. Sirve para
    # exigir que el parche conserve la firma de la funcion intervenida:
    # un fix que "arregla" borrando el def rompe el target.
    _DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(",
                         re.MULTILINE)

    @staticmethod
    def _defs(code: str) -> set:
        return set(LLMSecurityAnalyzer._DEF_RE.findall(code or ""))

    def apply_patch(self, file_path: str, vulnerable_code: str,
                    fixed_code: str,
                    project_root: Optional[str] = None) -> bool:
        """Aplica un parche con matching tolerante (literal -> normalizado -> fuzzy).

        Contrato de seguridad (RNF-09: nada se escribe sin respaldo
        verificable, y nada queda roto tras escribir):

        1. `file_path` debe resolver dentro de `project_root` si se da.
        2. `fixed_code` debe ser Python sintacticamente valido.
        3. El parche debe conservar las firmas `def` del bloque que
           reemplaza.
        4. Se escribe un respaldo y se relee para confirmar que quedo
           identico al original ANTES de tocar el archivo.
        5. El archivo COMPLETO resultante debe compilar; si no, no se
           escribe (y si ya se escribio, se revierte desde el respaldo).

        Deja el detalle en `self.last_patch_report` y la ruta del
        respaldo en `self.last_backup_path`, para que quien llame pueda
        registrarlos en la bitacora de auditoria.
        """
        import difflib

        self.last_backup_path = ""
        self.last_patch_report = {"ok": False, "strategy": "", "backup": "",
                                  "reason": ""}

        def _fail(reason: str) -> bool:
            if reason:
                log.error(reason)
            self.last_patch_report["reason"] = reason
            return False

        def _drop_backup(path: str):
            try:
                Path(path).unlink()
            except OSError:
                pass
            self.last_backup_path = ""
            self.last_patch_report["backup"] = ""

        try:
            target = Path(file_path).resolve()
        except Exception as e:
            return _fail(f"path invalido: {e}")

        if project_root:
            try:
                root = Path(project_root).resolve()
                if root not in target.parents and target != root:
                    return _fail(f"path fuera del proyecto: {target}")
            except Exception as e:
                return _fail(f"validacion de path fallo: {e}")

        if not target.is_file():
            return _fail(f"no es archivo: {target}")

        # Sanity check barato del fix, SIN poder de veto. Los fixes del
        # catalogo son fragmentos, no modulos: viven indentados dentro de
        # una funcion, y algunos abren un bloque que se cierra fuera del
        # fragmento. `ast.parse` sobre el fragmento crudo rechazaba 22 de
        # los 24 fixes del catalogo, y por eso el boton "Aplicar parche"
        # no funcionaba para casi ningun escenario. Quien decide es la
        # validacion del ARCHIVO COMPLETO, mas abajo: es estrictamente
        # mas fuerte y es la unica que puede juzgar un fragmento.
        try:
            ast.parse(textwrap.dedent(fixed_code))
        except SyntaxError as e:
            log.debug(f"fragmento no parsea aislado ({e}); "
                      f"se valida contra el archivo completo")

        vuln = (vulnerable_code or "").strip("\n")
        fix = (fixed_code or "").strip("\n")
        if not vuln:
            return _fail("vulnerable_code vacio")

        # El fix debe conservar las funciones que interviene.
        lost = self._defs(vuln) - self._defs(fix)
        if lost:
            return _fail(f"el parche elimina la firma de {sorted(lost)}")

        backup_path = ""
        original = ""
        try:
            with open(target, "r", encoding="utf-8") as f:
                original = f.read()

            # --- Respaldo verificable (RNF-09) ---
            backup_path = (f"{target}.backup."
                           f"{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}")
            with open(backup_path, "w", encoding="utf-8") as f:
                f.write(original)
            with open(backup_path, "r", encoding="utf-8") as f:
                if f.read() != original:
                    _drop_backup(backup_path)
                    return _fail("el respaldo no coincide con el original")
            self.last_backup_path = backup_path
            self.last_patch_report["backup"] = backup_path

            # --- Candidatos, sin escribir todavia ---
            # Se generan en orden de confianza (literal, normalizado,
            # fuzzy) y se acepta el PRIMERO cuyo archivo completo
            # compile. Un match literal puede acertar el texto y aun asi
            # romper la indentacion del archivo; en ese caso el
            # normalizado, que reindenta el fix, es el correcto.
            def _candidates():
                # 1) Literal
                if vuln in original:
                    yield "literal", original.replace(vuln, fix, 1)

                # 2) Normalizado por linea (reindenta el fix)
                def _norm(s: str) -> str:
                    return "\n".join(line.strip() for line in s.splitlines()
                                     if line.strip())

                vuln_norm = _norm(vuln)
                if vuln_norm:
                    orig_lines = original.splitlines()
                    vuln_lines = [ln for ln in vuln.splitlines() if ln.strip()]
                    window = len(vuln_lines)
                    for i in range(0, len(orig_lines) - window + 1):
                        chunk = orig_lines[i:i + window]
                        if _norm("\n".join(chunk)) != vuln_norm:
                            continue
                        m = re.match(r"^(\s*)", orig_lines[i])
                        indent = m.group(1) if m and orig_lines[i] else ""
                        fix_indented = "\n".join(
                            (indent + ln) if ln else ln
                            for ln in fix.splitlines()
                        )
                        new_lines = (orig_lines[:i]
                                     + fix_indented.splitlines()
                                     + orig_lines[i + window:])
                        content = "\n".join(new_lines)
                        if not content.endswith("\n"):
                            content += "\n"
                        yield "normalized", content
                        break

                # 3) Fuzzy
                matcher = difflib.SequenceMatcher(None, original, vuln)
                ratio = matcher.ratio()
                if ratio > 0.6:
                    match = matcher.find_longest_match(0, len(original),
                                                       0, len(vuln))
                    if match.size > 20:
                        yield (f"fuzzy({ratio:.2f})",
                               original[:match.a] + fix
                               + original[match.a + match.size:])

            new_content = None
            strategy = ""
            found_match = False
            last_syntax_err = ""
            for name, content in _candidates():
                found_match = True
                # El archivo COMPLETO debe seguir compilando: un fragmento
                # valido puede producir un archivo invalido (indentacion
                # rota, bloque partido a la mitad).
                try:
                    ast.parse(content)
                except SyntaxError as e:
                    last_syntax_err = f"{name}: {e}"
                    log.debug(f"candidato {name} descartado: {e}")
                    continue
                new_content, strategy = content, name
                break

            if new_content is None:
                _drop_backup(backup_path)
                if found_match:
                    return _fail("el archivo resultante no compila "
                                 f"({last_syntax_err})")
                return _fail("no se encontro el bloque vulnerable")

            with open(target, "w", encoding="utf-8") as f:
                f.write(new_content)

            # Releer del disco y revertir si algo salio mal al escribir.
            try:
                with open(target, "r", encoding="utf-8") as f:
                    ast.parse(f.read())
            except SyntaxError as e:
                with open(target, "w", encoding="utf-8") as f:
                    f.write(original)
                return _fail(f"archivo roto tras escribir, revertido: {e}")

            log.info(f"patch {strategy} -> {target}")
            self.last_patch_report.update({"ok": True, "strategy": strategy,
                                           "reason": ""})
            return True
        except Exception as e:
            # Si ya habia respaldo y el archivo pudo quedar a medias,
            # devolverlo al estado previo.
            if backup_path and Path(backup_path).is_file() and original:
                try:
                    with open(target, "w", encoding="utf-8") as f:
                        f.write(original)
                except OSError:
                    pass
            traceback.print_exc()
            return _fail(f"error aplicando parche: {e}")

    def verify_patch_closes(self, key: str, base_url: str,
                            target_file: str = "cms/app.py",
                            wait_reload: float = 1.5,
                            timeout: float = 4.0) -> Dict[str, Any]:
        """Cierra el lazo: tras aplicar un fix, re-lanza ESE ataque y
        confirma que ya no funciona.

        Requiere el target corriendo: Flask en debug recarga el archivo
        parcheado solo. `wait_reload` da margen a esa recarga.

        Devuelve:
          {"key", "closed": bool, "still_vulnerable": bool,
           "result": <AttackResult.to_dict() | None>}
        - closed=True  -> el ataque ya falla (parche efectivo)
        - closed=False -> el ataque sigue funcionando o no se pudo correr
        """
        import time as _time

        from attacks.cms_attacker import CMSAttacker

        if wait_reload and wait_reload > 0:
            _time.sleep(wait_reload)
        try:
            attacker = CMSAttacker(base_url, target_file=target_file,
                                   fast=True, timeout=timeout)
            result = attacker.run_attack_by_name(key)
        except Exception as e:
            log.error(f"verify_patch_closes fallo para {key}: {e}")
            return {"key": key, "closed": False, "still_vulnerable": False,
                    "result": None, "error": str(e)}
        still = bool(result is not None and result.success)
        return {
            "key": key,
            "closed": (result is not None and not result.success),
            "still_vulnerable": still,
            "result": result.to_dict() if result is not None else None,
        }

    def generate_report(self, analyses: List[SecurityAnalysis],
                        output_file: Optional[str] = None,
                        summary: Optional[dict] = None,
                        attack_results: Optional[list] = None,
                        diff: Optional[dict] = None) -> str:
        """Reporte HTML enriquecido.

        - summary: dict de CMSAttacker.get_summary() para metrics + posture
        - attack_results: lista AttackResult para timeline
        - diff: lab.persistence.diff_runs() para mostrar comparativa
        """
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sev_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for a in analyses:
            sev_count[a.severity] = sev_count.get(a.severity, 0) + 1

        body_parts = []
        for i, a in enumerate(analyses, 1):
            sev = a.severity
            cvss_pct = max(0.0, min(10.0, float(a.cvss_score))) * 10
            mit_html = "".join(f"<li>{_html_esc(s)}</li>" for s in a.mitigation_steps)
            ref_html = "".join(
                f"<li><a href='{_html_esc(r)}' target='_blank' rel='noopener'>"
                f"{_html_esc(r)}</a></li>"
                for r in a.references
            ) if a.references else ""
            body_parts.append(f"""
<div class="vuln sev-{sev}">
  <div class="vuln-head">
    <div>
      <span class="num">#{i:02d}</span>
      <h3>{_html_esc(a.vulnerability_name)}</h3>
      <div class="meta">
        <span class="badge sev-{sev}">{sev}</span>
        <span class="badge owasp">{_html_esc(a.owasp_category or '-')}</span>
        <span class="badge cwe">{_html_esc(a.cwe or 'CWE-?')}</span>
        <span class="badge src">{_html_esc(a.source)}</span>
      </div>
    </div>
    <div class="cvss-box">
      <div class="cvss-label">CVSS</div>
      <div class="cvss-value">{a.cvss_score:.1f}</div>
      <div class="cvss-bar"><div class="cvss-fill" style="width:{cvss_pct:.0f}%"></div></div>
    </div>
  </div>

  <div class="vuln-grid">
    <div>
      <h4>Explicacion</h4>
      <p>{_html_esc(a.explanation)}</p>
      <h4>Impacto</h4>
      <p>{_html_esc(a.impact)}</p>
    </div>
    <div>
      <h4>Mitigacion</h4>
      <ul>{mit_html}</ul>
      {f'<h4>Referencias</h4><ul>{ref_html}</ul>' if ref_html else ''}
    </div>
  </div>

  <div class="diff">
    <div class="diff-pane vuln-pane">
      <div class="diff-label">Codigo vulnerable</div>
      <pre>{_html_esc(a.vulnerable_code or '(no extraido)')}</pre>
    </div>
    <div class="diff-pane fix-pane">
      <div class="diff-label">Codigo corregido</div>
      <pre>{_html_esc(a.fixed_code or '(sin fix)')}</pre>
    </div>
  </div>
</div>
""")

        bars_html = "".join(
            f"<div class='bar-row'>"
            f"<span class='bar-label sev-{s}'>{s}</span>"
            f"<div class='bar-track'>"
            f"<div class='bar-fill bar-{s}' style='width:{(c / max(1, len(analyses))) * 100:.0f}%'></div>"
            f"</div><span class='bar-count'>{c}</span></div>"
            for s, c in sev_count.items()
        )

        # Posture ring + duration + requests
        posture_section = ""
        if summary:
            posture = float(summary.get("posture_score", 100.0))
            color = ("#6a9c78" if posture >= 80
                     else "#c2a26a" if posture >= 60
                     else "#c98e64" if posture >= 40 else "#c97064")
            R = 70
            offset = 2 * 3.14159 * R * (1 - posture / 100)
            verdict = ("Aceptable" if posture >= 80
                       else "Mejorable" if posture >= 60
                       else "Preocupante" if posture >= 40 else "Critica")
            posture_section = f"""
    <section class="posture">
      <div class="ring">
        <svg viewBox="0 0 160 160" width="160" height="160">
          <circle cx="80" cy="80" r="{R}" fill="none"
                  stroke="#262c34" stroke-width="8"/>
          <circle cx="80" cy="80" r="{R}" fill="none"
                  stroke="{color}" stroke-width="8" stroke-linecap="round"
                  stroke-dasharray="{2 * 3.14159 * R:.1f}"
                  stroke-dashoffset="{offset:.1f}"
                  transform="rotate(-90 80 80)"/>
        </svg>
        <div class="ring-num" style="color:{color}">
          {posture:.0f}<small>POSTURE</small>
        </div>
      </div>
      <div class="ring-meta">
        <h3>Veredicto: <span style="color:{color}">{verdict}</span></h3>
        <ul>
          <li>Total ataques: <b>{summary.get('total_attacks', '?')}</b></li>
          <li>Hits: <b>{summary.get('successful', 0)}</b></li>
          <li>Duracion: <b>{summary.get('total_duration_ms', 0)} ms</b></li>
          <li>Requests: <b>{summary.get('total_requests', 0)}</b></li>
        </ul>
      </div>
    </section>"""

        # Timeline de ataques (SVG simple)
        timeline_section = ""
        if attack_results:
            COLORS = {"CRITICAL": "#c97064", "HIGH": "#c2a26a",
                      "MEDIUM": "#94a0b3", "LOW": "#6a9c78"}
            n = len(attack_results)
            w = 700
            h = 110
            xstep = (w - 40) / max(1, n - 1) if n > 1 else 0
            dots = []
            for i, r in enumerate(attack_results):
                x = 20 + i * xstep
                y = {"CRITICAL": 25, "HIGH": 50,
                     "MEDIUM": 75, "LOW": 100}.get(
                    getattr(r, "severity", "MEDIUM"), 70)
                color = COLORS.get(getattr(r, "severity", "MEDIUM"), "#94a0b3")
                success = getattr(r, "success", False)
                if success:
                    dots.append(
                        f'<circle cx="{x:.1f}" cy="{y}" r="5" '
                        f'fill="{color}" stroke="#0d1014" stroke-width="1"/>')
                else:
                    dots.append(
                        f'<g transform="translate({x:.1f}, {y})" '
                        f'stroke="{color}" stroke-width="1.5">'
                        f'<line x1="-4" y1="-4" x2="4" y2="4"/>'
                        f'<line x1="-4" y1="4" x2="4" y2="-4"/></g>')
            timeline_section = f"""
    <section class="timeline">
      <h2>Linea de tiempo</h2>
      <svg viewBox="0 0 {w} {h}" width="100%" height="{h}">
        <text x="6" y="28" fill="#6c727d" font-size="9">CRITICAL</text>
        <text x="6" y="53" fill="#6c727d" font-size="9">HIGH</text>
        <text x="6" y="78" fill="#6c727d" font-size="9">MEDIUM</text>
        <text x="6" y="103" fill="#6c727d" font-size="9">LOW</text>
        {''.join(dots)}
      </svg>
      <div class="timeline-legend">
        <span><span class="dot success"></span> hit</span>
        <span><span class="dot fail"></span> miss</span>
      </div>
    </section>"""

        # Diff post-parche
        diff_section = ""
        if diff and not diff.get("error"):
            fixed = diff.get("fixed", [])
            new = diff.get("new", [])
            persisted = diff.get("persisted", [])
            d_post = diff.get("delta_posture", 0)
            d_color = ("#6a9c78" if d_post >= 0 else "#c97064")
            sign = "+" if d_post >= 0 else ""
            diff_section = f"""
    <section class="diff-section">
      <h2>Comparativa con corrida anterior</h2>
      <div class="diff-cards">
        <div class="diff-card-big">
          <div class="card-label">Delta posture</div>
          <div class="card-value" style="color:{d_color}">
            {sign}{d_post:.1f}
          </div>
        </div>
        <div class="diff-card-big">
          <div class="card-label">Vulns resueltas</div>
          <div class="card-value" style="color:#6a9c78">{len(fixed)}</div>
        </div>
        <div class="diff-card-big">
          <div class="card-label">Vulns nuevas</div>
          <div class="card-value" style="color:#c97064">{len(new)}</div>
        </div>
        <div class="diff-card-big">
          <div class="card-label">Persistentes</div>
          <div class="card-value">{len(persisted)}</div>
        </div>
      </div>
      <div class="diff-detail">
        <div>
          <h4 style="color:#8bb89a">Resueltas tras el parche</h4>
          <ul>{''.join(f'<li>{_html_esc(h["attack_type"])}</li>' for h in fixed) or '<li>(ninguna)</li>'}</ul>
        </div>
        <div>
          <h4 style="color:#d49185">Nuevas vulnerabilidades</h4>
          <ul>{''.join(f'<li>{_html_esc(h["attack_type"])}</li>' for h in new) or '<li>(ninguna)</li>'}</ul>
        </div>
      </div>
    </section>"""

        html = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Reporte de Seguridad</title>
<style>
{_REPORT_CSS}
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">CyberSec CMS Lab</div>
      <h1>Reporte de analisis de seguridad</h1>
      <div class="ts">Generado: {ts} &middot; {len(analyses)} hallazgos</div>
    </header>

    <section class="summary">
      <div class="card">
        <div class="card-label">Total</div>
        <div class="card-value">{len(analyses)}</div>
      </div>
      <div class="card crit">
        <div class="card-label">Critical</div>
        <div class="card-value">{sev_count['CRITICAL']}</div>
      </div>
      <div class="card high">
        <div class="card-label">High</div>
        <div class="card-value">{sev_count['HIGH']}</div>
      </div>
      <div class="card med">
        <div class="card-label">Medium</div>
        <div class="card-value">{sev_count['MEDIUM']}</div>
      </div>
      <div class="card low">
        <div class="card-label">Low</div>
        <div class="card-value">{sev_count['LOW']}</div>
      </div>
    </section>

    {posture_section}

    <section class="dist">
      <h2>Distribucion por severidad</h2>
      {bars_html}
    </section>

    {timeline_section}

    {diff_section}

    <section class="findings">
      <h2>Hallazgos detallados</h2>
      {''.join(body_parts)}
    </section>

    <footer>
      <div>CyberSec CMS Lab &middot; uso exclusivamente educativo</div>
    </footer>
  </div>
</body>
</html>
"""
        if output_file:
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(html)
        return html


# Alias retrocompatible: el analizador usa Groq + Llama 3.3, no GPT de
# OpenAI. Se conserva el nombre viejo para no romper imports externos.
GPTSecurityAnalyzer = LLMSecurityAnalyzer


_REPORT_CSS = """
:root {
  --bg: #0d1014;
  --bg-card: #161a20;
  --bg-card-2: #1c2128;
  --txt: #e6e8eb;
  --txt-mid: #a8aeb8;
  --txt-dim: #6c727d;
  --border: #262c34;
  --accent: #adb4bd;
  --critical: #c97064;
  --high: #c2a26a;
  --medium: #94a0b3;
  --low: #6a9c78;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--txt);
  font-family: 'Inter', system-ui, -apple-system, sans-serif;
  font-weight: 400;
}
.wrap { max-width: 1200px; margin: 0 auto; padding: 32px 24px; }
header { text-align: center; padding-bottom: 24px;
         border-bottom: 1px solid var(--border); margin-bottom: 24px; }
.brand { font-size: 0.75rem; letter-spacing: 0.18em; color: var(--accent);
         text-transform: uppercase; }
header h1 { margin: 8px 0; color: var(--txt); font-size: 1.8rem;
            font-weight: 600; letter-spacing: -0.01em; }
.ts { color: var(--txt-dim); font-size: 0.8rem; }

.summary { display: grid;
           grid-template-columns: repeat(auto-fit, minmax(150px,1fr));
           gap: 12px; margin-bottom: 24px; }
.card { background: var(--bg-card); border: 1px solid var(--border);
        border-radius: 8px; padding: 16px; text-align: center; }
.card.crit { border-left: 3px solid var(--critical); }
.card.high { border-left: 3px solid var(--high); }
.card.med  { border-left: 3px solid var(--medium); }
.card.low  { border-left: 3px solid var(--low); }
.card-label { color: var(--txt-dim); font-size: 0.7rem; letter-spacing: 0.08em;
              text-transform: uppercase; margin-bottom: 6px; font-weight: 500; }
.card-value { font-size: 1.8rem; font-weight: 600; color: var(--txt); }

.dist { background: var(--bg-card); padding: 18px 22px; border-radius: 8px;
        border: 1px solid var(--border); margin-bottom: 24px; }
.dist h2 { margin: 0 0 12px 0; font-size: 0.95rem; font-weight: 600; }
.bar-row { display: flex; align-items: center; gap: 12px; margin: 6px 0; }
.bar-label { width: 90px; font-size: 0.75rem; letter-spacing: 0.04em; }
.bar-label.sev-CRITICAL { color: var(--critical); }
.bar-label.sev-HIGH     { color: var(--high); }
.bar-label.sev-MEDIUM   { color: var(--medium); }
.bar-label.sev-LOW      { color: var(--low); }
.bar-track { flex: 1; height: 6px; background: rgba(255,255,255,0.04);
             border: 1px solid var(--border); border-radius: 3px;
             overflow: hidden; }
.bar-fill { height: 100%; transition: width 0.6s; }
.bar-CRITICAL { background: var(--critical); }
.bar-HIGH     { background: var(--high); }
.bar-MEDIUM   { background: var(--medium); }
.bar-LOW      { background: var(--low); }
.bar-count { width: 32px; text-align: right; color: var(--txt-dim); }

.findings h2 { font-size: 0.95rem; font-weight: 600; }
.vuln { background: var(--bg-card); border: 1px solid var(--border);
        border-radius: 8px; padding: 22px; margin: 16px 0; }
.vuln.sev-CRITICAL { border-left: 3px solid var(--critical); }
.vuln.sev-HIGH     { border-left: 3px solid var(--high); }
.vuln.sev-MEDIUM   { border-left: 3px solid var(--medium); }
.vuln.sev-LOW      { border-left: 3px solid var(--low); }

.vuln-head { display: flex; justify-content: space-between;
             align-items: flex-start; gap: 24px; margin-bottom: 16px; }
.vuln-head .num { color: var(--txt-dim); font-size: 0.85rem; }
.vuln-head h3 { margin: 4px 0 8px 0; font-size: 1.15rem; font-weight: 600; }
.meta { display: flex; gap: 6px; flex-wrap: wrap; }
.badge { padding: 3px 10px; border-radius: 4px; font-size: 0.7rem;
         letter-spacing: 0.04em; font-weight: 600; }
.badge.sev-CRITICAL { background: rgba(201,112,100,0.12); color: #d49185;
                      border: 1px solid rgba(201,112,100,0.4); }
.badge.sev-HIGH     { background: rgba(194,162,106,0.12); color: #d4b486;
                      border: 1px solid rgba(194,162,106,0.4); }
.badge.sev-MEDIUM   { background: rgba(148,160,179,0.12); color: #c0c5cc;
                      border: 1px solid rgba(148,160,179,0.4); }
.badge.sev-LOW      { background: rgba(106,156,120,0.12); color: #8bb89a;
                      border: 1px solid rgba(106,156,120,0.4); }
.badge.owasp { background: rgba(173,180,189,0.10); color: var(--accent);
               border: 1px solid var(--border); }
.badge.cwe   { background: rgba(173,180,189,0.10); color: var(--accent);
               border: 1px solid var(--border); }
.badge.src   { background: var(--bg-card-2); color: var(--txt-dim);
               border: 1px solid var(--border); text-transform: uppercase; }

.cvss-box { min-width: 220px; text-align: right; }
.cvss-label { color: var(--txt-dim); font-size: 0.7rem; letter-spacing: 0.08em;
              text-transform: uppercase; }
.cvss-value { font-size: 1.8rem; color: var(--txt); font-weight: 600;
              margin: 2px 0 6px 0; }
.cvss-bar { height: 6px; background: rgba(255,255,255,0.04);
            border: 1px solid var(--border); border-radius: 3px;
            overflow: hidden; }
.cvss-fill { height: 100%;
             background: linear-gradient(90deg, var(--low) 0%,
                                          var(--high) 50%, var(--critical) 100%); }

.vuln-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 24px;
             margin: 16px 0; }
.vuln-grid h4 { font-size: 0.78rem; color: var(--accent); margin: 12px 0 6px 0;
                letter-spacing: 0.04em; font-weight: 600;
                text-transform: uppercase; }
.vuln-grid p { color: var(--txt-mid); line-height: 1.55; margin: 0;
               font-size: 0.88rem; }
.vuln-grid ul { margin: 0; padding-left: 20px; color: var(--txt-mid); }
.vuln-grid li { margin: 4px 0; font-size: 0.85rem; }
.vuln-grid a { color: var(--accent); text-decoration: none; word-break: break-all; }
.vuln-grid a:hover { text-decoration: underline; }

.diff { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 16px; }
.diff-pane { background: #0a0d11; border-radius: 6px; padding: 12px 14px;
             font-size: 0.78rem; border: 1px solid var(--border); }
.vuln-pane { border-left: 3px solid var(--critical); }
.fix-pane  { border-left: 3px solid var(--low); }
.diff-label { font-size: 0.7rem; letter-spacing: 0.08em;
              text-transform: uppercase; font-weight: 600;
              margin-bottom: 6px; }
.vuln-pane .diff-label { color: #d49185; }
.fix-pane .diff-label { color: #8bb89a; }
.diff-pane pre { margin: 0; color: var(--txt-mid); white-space: pre-wrap;
                 word-break: break-word; line-height: 1.5;
                 font-family: 'JetBrains Mono', monospace; }

footer { margin-top: 32px; padding-top: 16px;
         border-top: 1px solid var(--border);
         text-align: center; color: var(--txt-dim);
         font-size: 0.75rem; letter-spacing: 0.04em; }

@media (max-width: 800px) {
  .vuln-head { flex-direction: column; }
  .vuln-grid { grid-template-columns: 1fr; }
  .diff { grid-template-columns: 1fr; }
  .cvss-box { text-align: left; }
  .posture { flex-direction: column !important; }
}

/* Posture ring */
.posture {
  display: flex; gap: 30px; align-items: center;
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 22px; margin-bottom: 24px;
}
.ring { position: relative; width: 160px; height: 160px;
        flex-shrink: 0; }
.ring-num {
  position: absolute; inset: 0; display: flex;
  flex-direction: column; align-items: center; justify-content: center;
  font-size: 2.4rem; font-weight: 600;
}
.ring-num small {
  font-size: 0.6rem; letter-spacing: 0.12em; color: var(--txt-dim);
  font-weight: 500; margin-top: 4px;
}
.ring-meta h3 { margin: 0 0 8px 0; font-size: 1.1rem; font-weight: 500; }
.ring-meta ul { margin: 0; padding: 0; list-style: none; }
.ring-meta li { color: var(--txt-mid); margin: 4px 0; font-size: 0.88rem; }
.ring-meta li b { color: var(--txt); }

/* Timeline */
.timeline {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 18px 22px; margin-bottom: 24px;
}
.timeline h2 { margin: 0 0 12px 0; font-size: 1rem; font-weight: 600; }
.timeline svg { background: #0a0d11; border: 1px solid var(--border);
                border-radius: 6px; }
.timeline-legend {
  margin-top: 8px; display: flex; gap: 14px;
  color: var(--txt-dim); font-size: 0.78rem;
}
.dot { display: inline-block; width: 8px; height: 8px;
       border-radius: 50%; margin-right: 4px; vertical-align: middle; }
.dot.success { background: var(--accent); }
.dot.fail    { background: var(--critical); border-radius: 0; }

/* Diff section */
.diff-section {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 18px 22px; margin-bottom: 24px;
}
.diff-section h2 { margin: 0 0 12px 0; font-size: 1rem; font-weight: 600; }
.diff-cards { display: grid;
              grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
              gap: 12px; margin-bottom: 16px; }
.diff-card-big {
  background: #0a0d11; border: 1px solid var(--border);
  border-radius: 6px; padding: 14px; text-align: center;
}
.diff-card-big .card-label {
  font-size: 0.7rem; color: var(--txt-dim);
  letter-spacing: 0.08em; text-transform: uppercase;
  font-weight: 500;
}
.diff-card-big .card-value {
  font-size: 1.7rem; font-weight: 600; margin-top: 4px;
  color: var(--txt);
}
.diff-detail { display: grid; grid-template-columns: 1fr 1fr;
               gap: 18px; }
.diff-detail h4 { margin: 0 0 6px 0; font-size: 0.78rem;
                   letter-spacing: 0.06em; text-transform: uppercase; }
.diff-detail ul { margin: 0; padding-left: 20px; color: var(--txt-mid); }
.diff-detail li { font-size: 0.85rem; margin: 3px 0; }
"""


def _extract_json(text: str) -> str:
    """Extrae el primer objeto JSON balanceado de la respuesta del LLM.

    Tolera fences (```json ... ```), texto introductorio ("Aqui esta el
    JSON:") o saltos de linea antes/despues del objeto. Si no encuentra
    un objeto balanceado, devuelve el texto original (json.loads fallara
    y el caller cae al fallback determinista).
    """
    if not text:
        return ""
    # Quitar fences de markdown si los hay.
    fenced = re.search(r"```(?:json)?\s*(.+?)\s*```", text, re.DOTALL)
    if fenced:
        text = fenced.group(1)
    start = text.find("{")
    if start == -1:
        return text.strip()
    # Escanear con conteo de llaves respetando strings y escapes para
    # cerrar en la llave correcta y no en una anidada.
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]
    return text[start:].strip()


def _html_esc(s: Any) -> str:
    if s is None:
        return ""
    return (str(s).replace("&", "&amp;")
                  .replace("<", "&lt;")
                  .replace(">", "&gt;")
                  .replace('"', "&quot;"))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    class Mock:
        attack_type = "SQL Injection - Login Bypass"
        severity = "CRITICAL"
        target_url = "http://localhost:5000/login"
        payload = "admin'--"
        response_snippet = "Acceso confirmado"
        vulnerable_code = "query = f\"SELECT * FROM user WHERE u='{u}'\"\ncursor.execute(query)"
        target_file = None
        owasp = "A03:2021"
        cwe = "CWE-89"
        key = "sql"

    a = LLMSecurityAnalyzer()
    analysis = a.analyze_vulnerability(Mock())
    print(f"vuln:    {analysis.vulnerability_name}")
    print(f"source:  {analysis.source}")
    print(f"cvss:    {analysis.cvss_score}")
    print(f"owasp:   {analysis.owasp_category}")
    print(f"fix len: {len(analysis.fixed_code)}")
