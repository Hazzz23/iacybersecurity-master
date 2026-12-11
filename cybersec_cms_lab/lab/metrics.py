"""Metricas de deteccion: matriz de confusion y precision/recall/F1.

Evalua al `CMSAttacker` COMO detector de vulnerabilidades contra un
ground-truth etiquetado. La metodologia reutiliza el ciclo del lab:

- Run VULNERABLE  -> los 12 endpoints SI son vulnerables  (positivos)
- Run PARCHEADO   -> los mismos 12 ya NO lo son            (negativos)

Cada ataque produce success=True (detecto) / False (no detecto). Cruzar
la prediccion con la etiqueta real da la matriz de confusion:

                        | Realmente vuln | Realmente sano |
  detecta  (success T)  |       TP       |       FP       |
  no detecta(success F) |       FN       |       TN       |

De ahi salen precision, recall, F1, accuracy, especificidad y FPR. El
modulo es puro (no hace IO ni red): recibe los resultados ya corridos.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Optional, Sequence


def _key_of(r: Any) -> str:
    if isinstance(r, dict):
        return r.get("key", "")
    return getattr(r, "key", "")


def _success_of(r: Any) -> bool:
    if isinstance(r, dict):
        return bool(r.get("success"))
    return bool(getattr(r, "success", False))


def _safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


@dataclass
class DetectionMetrics:
    """Resultado de evaluar el detector contra el ground-truth."""

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    accuracy: float = 0.0
    specificity: float = 0.0
    fpr: float = 0.0
    support_pos: int = 0
    support_neg: int = 0
    # Etiqueta por caso: "<key>@vuln" / "<key>@patched" -> TP|FP|TN|FN
    per_case: Dict[str, str] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    def to_dict(self) -> dict:
        d = asdict(self)
        d["total"] = self.total
        return d


def confusion_from_runs(
    vulnerable_results: Sequence[Any],
    patched_results: Sequence[Any],
    keys: Optional[Sequence[str]] = None,
) -> DetectionMetrics:
    """Construye la matriz de confusion a partir de dos corridas.

    vulnerable_results: AttackResult (o dicts) contra el target vulnerable
        -> etiqueta POSITIVA (la vuln existe de verdad).
    patched_results: los mismos ataques contra el target parcheado
        -> etiqueta NEGATIVA (la vuln ya no existe).
    keys: subconjunto de claves a evaluar; por defecto la union observada.
    """
    vuln_by_key = {_key_of(r): _success_of(r) for r in vulnerable_results}
    patched_by_key = {_key_of(r): _success_of(r) for r in patched_results}

    if keys is None:
        keys = sorted(set(vuln_by_key) | set(patched_by_key))

    m = DetectionMetrics()
    for k in keys:
        # Caso positivo: target vulnerable -> deberia detectar (success).
        if k in vuln_by_key:
            if vuln_by_key[k]:
                m.tp += 1
                m.per_case[f"{k}@vuln"] = "TP"
            else:
                m.fn += 1
                m.per_case[f"{k}@vuln"] = "FN"
        # Caso negativo: target parcheado -> NO deberia detectar.
        if k in patched_by_key:
            if patched_by_key[k]:
                m.fp += 1
                m.per_case[f"{k}@patched"] = "FP"
            else:
                m.tn += 1
                m.per_case[f"{k}@patched"] = "TN"

    m.support_pos = m.tp + m.fn
    m.support_neg = m.tn + m.fp
    m.precision = _safe_div(m.tp, m.tp + m.fp)
    m.recall = _safe_div(m.tp, m.tp + m.fn)
    m.f1 = _safe_div(2 * m.precision * m.recall, m.precision + m.recall)
    m.accuracy = _safe_div(m.tp + m.tn, m.total)
    m.specificity = _safe_div(m.tn, m.tn + m.fp)
    m.fpr = _safe_div(m.fp, m.fp + m.tn)
    return m


def format_confusion_matrix(m: DetectionMetrics) -> str:
    """Matriz de confusion en texto plano (consola / logs)."""
    return (
        "                      | Realmente vuln | Realmente sano |\n"
        f"  detecta  (hit)      |   TP = {m.tp:<6} |   FP = {m.fp:<6} |\n"
        f"  no detecta (miss)   |   FN = {m.fn:<6} |   TN = {m.tn:<6} |"
    )


def format_metrics_markdown(m: DetectionMetrics) -> str:
    """Tabla Markdown lista para la memoria / README."""
    rows = [
        ("Precision", m.precision),
        ("Recall (sensibilidad)", m.recall),
        ("F1-score", m.f1),
        ("Accuracy", m.accuracy),
        ("Especificidad", m.specificity),
        ("Tasa de falsos positivos (FPR)", m.fpr),
    ]
    lines = ["| Metrica | Valor |", "|---|---|"]
    for name, val in rows:
        lines.append(f"| {name} | {val:.3f} |")
    lines += [
        "",
        f"Matriz de confusion: TP={m.tp} FP={m.fp} FN={m.fn} TN={m.tn} "
        f"(positivos={m.support_pos}, negativos={m.support_neg}, "
        f"total={m.total})",
    ]
    return "\n".join(lines)
