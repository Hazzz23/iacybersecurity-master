# Contribuir

Gracias por tu interés. Este es un laboratorio **educativo**; toda
contribución debe respetar su propósito.

## Reglas duras

- No modificar `tienda_kirby/`: es un target deliberadamente vulnerable.
- No agregar técnicas ofensivas reales (evasión de WAF, anti-detección,
  payloads con propósito de intrusión). El lab es para enseñar.
- No desplegar fuera de `localhost`.
- No agregar vulnerabilidades fuera del OWASP Top 10.

## Flujo

1. Forkeá y creá una rama: `git checkout -b mejora/mi-cambio`.
2. Instalá dependencias: `pip install -r cybersec_cms_lab/requirements.txt`.
3. Hacé el cambio con tests.
4. Corré la suite:
   ```bash
   cd cybersec_cms_lab
   pytest                 # rápidos
   ruff check .           # lint
   bandit -q -r . -x tests,cms,../tienda_kirby   # seguridad
   ```
5. Para cambios en ataques/fixes, corré también el e2e:
   `pytest -m slow`.
6. Abrí un PR describiendo el "por qué".

## Agregar una vulnerabilidad

Tocá **solo** `lab/catalog.py::VULNERABILITIES`. El attacker, el
analyzer (fallback), el dashboard y los tests se derivan de ahí.
Agregá también el vector en `attacks/vectors/<key>.py` y el fix en
`lab/fixes/<key>.py`.

## Estilo

- UI en español; logs internos en inglés breve.
- `ruff` + `black` (line-length 79). Type hints donde aporten.
- Mensajes de commit en imperativo y concisos.
