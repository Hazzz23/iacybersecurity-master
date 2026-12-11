"""Tab Playbook. Documentacion del flujo y catalogo."""
import streamlit as st

from dashboard.components import tab_header
from lab.catalog import VULNERABILITIES


def render(ss):
    st.markdown(tab_header(
        "Documentacion", "Playbook",
        "Guia rapida del flujo y referencia de vulnerabilidades."),
        unsafe_allow_html=True)

    st.markdown("""
### Flujo de trabajo

```
1. Attack    pestana Ataques        ejecutar 1 o 12 vectores
2. Analyze   pestana Analisis IA    Llama-3.3 o fallback local
3. Patch     pestana Parches        fix automatico con backup
4. Verify    re-ejecutar el ataque  debe fallar tras el parche
```

### Vulnerabilidades incluidas
""")

    rows = ["| Key | Vector | Severidad | OWASP | CWE |",
            "|-----|--------|-----------|-------|-----|"]
    for v in VULNERABILITIES:
        rows.append(f"| `{v.key}` | {v.name} | {v.severity} | "
                    f"{v.owasp} | {v.cwe} |")
    st.markdown("\n".join(rows))

    st.markdown("""
### Targets disponibles

- CMS Flask en `http://localhost:5000` &mdash; archivo `cms/app.py`
- Tienda Kirby en `http://localhost:8000` &mdash; archivo `../tienda_kirby/app.py`

### Posture score

```
posture = 100 - (penalty_actual / penalty_maximo) * 100
```

| Severidad | Peso |
|-----------|------|
| CRITICAL  | 25   |
| HIGH      | 15   |
| MEDIUM    |  8   |
| LOW       |  3   |

| Score   | Veredicto    |
|---------|--------------|
| 80-100  | Aceptable    |
| 60-79   | Mejorable    |
| 40-59   | Preocupante  |
| 0-39    | Critica      |

### Modo IA

- Con `GROQ_API_KEY` en el environment se usa Llama 3.3 70b.
- Sin API key se aplica el fallback local con plantillas de fix por
  categoria.

### Atajos del lanzador

```
python start.py              CMS + Kirby + Dashboard
python start.py --check      verificar puertos
python start.py --demo       correr ataques en consola
python start.py --self-test  smoke-test del proyecto
python start.py --no-kirby   sin tienda Kirby
python start.py --ci         modo headless
python start.py --clean      limpia uploads, DB del CMS y lab history
```

### Persistencia

DB del lab en `database/lab_history.db` (SQLite). Tablas: `runs`, `hits`,
`patches`, `baselines`. Modulo `lab.persistence`.
""")
