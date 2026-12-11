# CyberSec CMS Lab

[![tests](https://github.com/OWNER/REPO/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Laboratorio educativo de seguridad web. Un CMS Flask deliberadamente
vulnerable (12 vulnerabilidades del OWASP Top 10) y una tienda temática
("Kirby") como segundo target. El proyecto demuestra el ciclo completo
de un ingeniero de seguridad: **reconocer → atacar → detectar →
reparar → verificar**, con exploits que funcionan de verdad y parches
que se prueban automáticamente.

> El valor del lab no es "tener exploits", es **cerrar el círculo**:
> cada ataque tiene su fix, y un test e2e demuestra que tras parchear
> el ataque deja de funcionar. El *posture score* sube de 0 a 100.

---

## ⚠️ Aviso ético y legal

Este proyecto es **exclusivamente educativo** y está diseñado para
ejecutarse en `localhost`.

- **Solo** se ataca el CMS y la tienda incluidos, o sistemas de tu
  propiedad / con autorización **por escrito**.
- Atacar sistemas de terceros sin permiso es **ilegal** en casi toda
  jurisdicción (CFAA, Convenio de Budapest, etc.).
- El lab **no** incluye técnicas de evasión de defensas ni
  anti-detección: no es una herramienta ofensiva.
- El tab "Avanzado" exige una confirmación de autorización para
  cualquier host externo.

El autor no se responsabiliza por el uso indebido del material.

---

## El ciclo en una imagen

```mermaid
flowchart LR
    C[lab/catalog.py\n12 vulnerabilidades\nFUENTE UNICA] --> A[attacks/\nCMSAttacker]
    C --> P[ai_patcher/\nLLMSecurityAnalyzer]
    C --> D[dashboard/\nStreamlit]
    C --> T[tests/]
    A -->|AttackResult| P
    P -->|fix validado AST + backup| TGT[(cms/app.py\ntienda_kirby/app.py)]
    A -->|ataca| TGT
    P --> V{e2e: el ataque\nya falla?}
    V -->|si| OK[posture 0 -> 100]
    A --> DB[(lab_history.db)]
    P --> DB
    DB --> D
```

`lab/catalog.py` es la **única fuente de verdad**: el attacker, el
patcher, el dashboard y los tests se derivan de ahí. Agregar una
vulnerabilidad nueva es tocar un solo archivo.

---

## Las 12 vulnerabilidades

| Clave | Severidad | CVSS | OWASP | CWE | Nombre |
|-------|-----------|------|-------|-----|--------|
| `sql` | CRITICAL | 9.8 | A03:2021 | CWE-89 | SQL Injection (login bypass) |
| `ssti` | CRITICAL | 9.8 | A03:2021 | CWE-1336 | Server-Side Template Injection |
| `rce` | CRITICAL | 9.8 | A05:2021 | CWE-434 | File Upload → RCE |
| `cmd` | CRITICAL | 9.8 | A03:2021 | CWE-78 | Command Injection |
| `ssrf` | CRITICAL | 9.1 | A10:2021 | CWE-918 | Server-Side Request Forgery |
| `info` | CRITICAL | 8.6 | A01:2021 | CWE-200 | Information Disclosure |
| `csrf` | HIGH | 8.8 | A01:2021 | CWE-352 | Cross-Site Request Forgery |
| `idor` | HIGH | 8.1 | A01:2021 | CWE-639 | IDOR |
| `path` | HIGH | 7.5 | A01:2021 | CWE-22 | Path Traversal |
| `xss_stored` | HIGH | 7.4 | A03:2021 | CWE-79 | XSS Almacenado |
| `xss_reflected` | MEDIUM | 6.1 | A03:2021 | CWE-79 | XSS Reflejado |
| `redirect` | MEDIUM | 6.1 | A01:2021 | CWE-601 | Open Redirect |

Cada `Vulnerability` agrupa: explicación, impacto, payloads reforzados,
mitigaciones, patrón vulnerable exacto y código del fix.

---

## Técnicas avanzadas (independientes de los 12 vectores)

Tres módulos de pentest didáctico que ilustran cómo funcionan por
dentro las herramientas reales (no pretenden reemplazar a nuclei/ZAP):

- **Recon** (`attacks/recon.py`) — fingerprint, auditoría de cabeceras
  con score, cookies inseguras, métodos HTTP peligrosos, directory
  busting, archivos sensibles (`.git`, `.env`, backups), fuga de stack
  traces, detección de WAF (solo por cabeceras/página de bloqueo, nunca
  por el body) y un **exposure score 0-100**.
- **Exploit chains** (`attacks/chains.py`) — encadenan vulnerabilidades:
  SSTI/Path/debug exfiltran el `SECRET_KEY` → forja de cookie de sesión
  Flask → `/admin` sin contraseña.
- **Fuzzer DAST** (`attacks/fuzzer.py`) — spider + param mining +
  inyección automática (SQLi error/boolean/time, XSS, cmd, path, SSTI,
  open redirect) con filtros anti-falsos-positivos baseline-aware.

Los tres aplican la política de destino de `lab/target_policy.py`: por
defecto solo corren contra `localhost`, `127.0.0.1` o un host `.lab`. Un
host externo exige autorización explícita — la casilla de la pestaña
Avanzado, o `--authorized` en la CLI:

```bash
python -m attacks.recon http://localhost:5000
python -m attacks.fuzzer https://mi-sitio-propio.com --authorized
```

Los 12 vectores del catálogo (`CMSAttacker`) no admiten esa excepción:
están escritos contra los endpoints del lab y solo corren contra el
objetivo local.

---

## Quick start

```bash
# 1. Dependencias (recomendado: virtualenv)
cd cybersec_cms_lab
pip install -r requirements.txt

# 2. Verificar entorno
python start.py --check

# 3. Levantar todo (CMS :5000, Kirby :8000, dashboard :8501)
python start.py

# Opciones útiles
python start.py --no-kirby      # solo el CMS
python start.py --no-browser    # no abrir navegador
python start.py --self-test     # smoke test interno
python start.py --clean         # limpiar estado runtime
```

| Puerto | Servicio |
|--------|----------|
| 5000 | CMS Flask (target) |
| 8000 | Tienda Kirby (target) |
| 8501 | Dashboard Streamlit |

---

## Tests

```bash
pytest                 # unitarios (rápidos, ~10s)
pytest -m slow         # e2e: levanta el CMS parcheado y verifica que
                       # los 12 fixes cierran los ataques (~80s)
```

El e2e (`test_e2e_patch_closes.py`) aplica los 12 fixes a una copia de
`cms/app.py`, valida el AST, levanta el CMS en un puerto libre y
comprueba que los ataques CRITICAL/HIGH ya no funcionan, restaurando el
archivo al final.

---

## Medición

```bash
python -m lab.validation --reps 3      # ~80s, ambos targets
python -m lab.validation --target cms --reps 1   # corrida rápida
```

Por cada target y repetición: levanta el objetivo **vulnerable** en un
puerto libre y lanza los 12 vectores (fase A, positivos), aplica los 12
parches del catálogo, relanza exactamente los mismos vectores (fase B,
negativos) y comprueba que el objetivo sigue sirviendo sus endpoints.

Emite a `reports/` un `validacion_<ts>.md`, `.json` y `.csv` con la
matriz por escenario y los indicadores globales: tasa de detección,
tasa de mitigación, preservación funcional, tiempos y la matriz de
confusión del detector (precisión / recall / F1). El dashboard los
muestra en **Análisis → Validación**.

Ataque y verificación se reportan por separado: detectar termina en
cuanto un payload pega, mientras que verificar el cierre obliga a
agotar todos los payloads del vector para poder afirmar que ninguno
funciona.

> El arnés y los e2e modifican `app.py` mientras corren y lo restauran
> al terminar. No los lances en paralelo entre sí ni junto con `pytest`.

---

## Estructura

```
cybersec_cms_lab/
├── cybersec_cms_lab/        # proyecto principal
│   ├── lab/catalog.py       # ← FUENTE UNICA de las 12 vulns
│   ├── attacks/             # CMSAttacker + recon + chains + fuzzer
│   ├── ai_patcher/          # análisis y aplicación de fixes (AST + backup)
│   ├── dashboard/           # UI Streamlit (una pestaña por archivo)
│   ├── cms/app.py           # CMS vulnerable (target principal)
│   ├── lab/                 # snapshots, reset, persistencia, exporters
│   ├── tests/               # unitarios + e2e
│   └── start.py             # lanzador
└── tienda_kirby/            # segundo target (no modificar)
```

---

## Licencia

[MIT](LICENSE). Material educativo; ver el aviso ético arriba.
