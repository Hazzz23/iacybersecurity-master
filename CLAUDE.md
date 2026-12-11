# CyberSec CMS Lab — notas para Claude Code

## Reglas duras

- No modificar `tienda_kirby/`. Es target deliberadamente vulnerable con
  temática propia. Solo se usa como backend para atacar.
- No generar payloads con propósito ofensivo real. El lab es educativo.
- No desplegar el sistema fuera de `localhost`.

## Entradas críticas

- `start.py` — lanzador. Soporta `--check`, `--demo`, `--self-test`,
  `--clean`, `--no-kirby`, `--no-browser`, `--ci`. Fuerza
  `PYTHONUTF8=1` en los procesos hijos para evitar errores cp1252 en
  Windows.
- `lab/catalog.py` — fuente única de las 12 vulnerabilidades. Cada
  `Vulnerability` agrupa nombre, severidad, CVSS, OWASP, CWE, endpoint,
  payloads reforzados, fix y patrón vulnerable. Helpers:
  `patch_for(key, target)` devuelve `(patrón, fix)` para `cms` o
  `kirby`; `target_kind_from_file(path)` deriva el target.
- `lab/vulns/<key>.py` y `lab/vulns/kirby/<key>.py` — bloques
  vulnerables literales (texto exacto, whitespace original) de
  `cms/app.py` y `tienda_kirby/app.py`. **NO son módulos Python**: son
  fragmentos. No los pases por `ast.parse` aislados; su validez se
  verifica aplicándolos (test_catalog + e2e). Si tocas cualquiera de
  los dos `app.py`, regenera los patrones del target afectado.
- `lab/fixes/<key>.py` y `lab/fixes/kirby/<key>.py` — código corregido
  que reemplaza al patrón. Debe encajar contextualmente (variables,
  APIs, indentación) con el archivo del target correspondiente.
- `lab/snapshots.py` — snapshots `<app>.py.pristine` del estado
  vulnerable. `restore(target)` repone el código vulnerable (Flask
  debug-reload lo recarga). `resolve_target_path()` es la fuente única
  de dónde vive cada `app.py` — el proyecto está en un directorio
  anidado y resolver `../cms/app.py` a mano apunta fuera del paquete.
  `ensure_pristine` solo refresca el snapshot si el archivo vivo
  conserva los 12 patrones del catálogo (`is_fully_vulnerable`): así un
  cambio legítimo al target no deja el snapshot atrás para siempre, y
  código parcheado nunca puede pisarlo.
- `lab/reset.py` — `reset_lab()`: restaura código desde pristine +
  `POST /lab/reset` a cada target. Lo usa el botón del dashboard.
- `attacks/cms_attacker.py` — `CMSAttacker` consume el catálogo.
  `AttackResult.key` apunta al catálogo. Los vectores están en
  `attacks/vectors/<key>.py`.
- `attacks/recon.py` — `run_recon()` reconocimiento de pentest
  (fingerprint, cabeceras, cookies, métodos, dir-busting, archivos
  sensibles, leaks, WAF, CORS, exposure score). WAF se detecta SOLO
  por cabeceras/página de bloqueo, nunca por el body (CDN links dan
  falsos positivos).
- `attacks/chains.py` — `run_all_chains()` exploit chains: encadena
  vulnerabilidades (SSTI/path/debug → SECRET_KEY → forja cookie de
  sesión Flask → /admin sin login; disclosure → takeover).
- `attacks/fuzzer.py` — `run_fuzzer()` mini-DAST genérico: spider +
  param mining + inyección automática (SQLi error/boolean/time, XSS,
  cmd, path, SSTI, open redirect) en cualquier target. Pensado para
  auditar páginas propias con autorización.
- Estos 3 módulos son ADITIVOS e independientes de los 12 vectores y
  los fixes: NO afectan la regla atacar+reparar Kirby ni el ciclo
  12→0→12.
- `lab/target_policy.py` — RNF-02, aplicado en el MOTOR, no solo en la
  UI. `check_lab_target()` (los 12 vectores: solo objetivo local, sin
  excepción) y `check(url, authorized=)` (recon/fuzzer/chains: host
  externo solo con autorización explícita del llamador). El tab
  "Avanzado" y el de Recon pasan `authorized=` según su casilla; la CLI
  exige `--authorized`.
- `ai_patcher/llm_analyzer.py` — `LLMSecurityAnalyzer` (Groq + Llama
  3.3; `GPTSecurityAnalyzer` queda como alias retrocompatible). El
  fallback deriva el target del `AttackResult.target_file` y usa
  `patch_for(key, target)`. Temperatura 0.2, `response_format`
  json_object y 2 intentos antes de caer al fallback.
  `apply_patch` NO escribe si: el path sale de `project_root`, el fix no
  compila, el parche pierde una firma `def` del bloque que reemplaza, el
  respaldo releído no coincide con el original, o el archivo COMPLETO
  resultante no compila. Prueba literal → normalizado → fuzzy y acepta
  el primer candidato que compile; si no hay ninguno, borra el respaldo
  y deja el archivo intacto. Deja `last_backup_path` y
  `last_patch_report` para que el dashboard los registre.
- `lab/validation.py` — arnés de medición del Capítulo IV.
  `run_validation(targets, reps)` levanta cada target vulnerable en un
  puerto libre, lo ataca (fase A = positivos), aplica los 12 parches,
  lo vuelve a atacar (fase B = negativos) y mide detección, mitigación,
  preservación funcional, tiempos y matriz de confusión. Emite Tabla 9
  y Tabla 10 en md/json/csv a `reports/`. CLI:
  `python -m lab.validation --reps 3`. Restaura SIEMPRE el código del
  target en el `finally`; aborta si el puerto de desarrollo (5000/8000)
  está ocupado, porque entonces mediría otra cosa.
  Ataque y verificación se reportan POR SEPARADO a propósito: detectar
  para en el primer payload que pega, verificar el cierre debe agotar
  todos. Promediarlos juntos escondería eso.
  NO correr `pytest` mientras el arnés corre: ambos mutan el mismo
  `app.py` y los tests leerían el archivo en fase parcheada.
- `lab/procutil.py` — arranque/parada de los targets. `kill_process_tree`
  (Flask debug deja un proceso hijo reloader que sobrevive a
  `terminate()` y se queda con el puerto), `free_port`, `launch_source`.
  Lo usan `lab/validation.py` y `tests/_procutil.py`.
- `lab/persistence.py` — SQLite `database/lab_history.db`.
- `lab/exporters.py` — JSON / CSV / Markdown.
- `dashboard/` — entrada en `app.py`. Theme aislado (`theme.py`),
  helpers en `components.py`, una pestaña por archivo en `tabs/`.
  `dashboard/cache.py` envuelve las lecturas de `persistence` con
  `@st.cache_data(ttl=8)`; tras cualquier escritura (save_run,
  save_patch, save_baseline, reset) hay que llamar `cache.invalidate()`.
  Usar `components.diff_view` (st.code nativo), NO `diff_block` (HTML
  crudo): el `<pre>` inyectado dispara el bug `removeChild` de
  Streamlit. No reintroducir animaciones CSS `infinite` ni
  `animation` global en `.stMarkdown` (causaban lag por repaint).
- `dashboard/theme.css` — tema. Tokens de superficie, borde, texto,
  elevación (`--sh-*`) y movimiento (`--ease`, `--dur`). El fondo son
  tres capas ESTÁTICAS (rejilla 34px + dos halos radiales) con
  `background-attachment: fixed`: da profundidad sin repintar.
  Reglas fijadas en `tests/test_theme.py`, no relajarlas:
  · nada de `infinite` ni `animation` global en `.stMarkdown`;
  · todo keyframe definido debe usarse, y toda `animation` existir;
  · `prefers-reduced-motion` anula duraciones y delays;
  · los nombres de clase (`.card`, `.chip`, `.sev`, `.term-box`…) los
    inyecta el Python como string: renombrarlos rompe la UI en silencio.
- El escalonado de entrada va en el CONTENEDOR (`stColumn`,
  `stElementContainer`), no en el elemento: Streamlit envuelve cada
  métrica en su propia columna, así que un `nth-child` sobre
  `[data-testid="stMetric"]` da siempre 0ms.
- El comodín `[data-testid="stSidebar"] *` debe excluir
  `[data-testid="stIconMaterial"]`: si no, los iconos del sidebar pierden
  la fuente Material y el chevron sale como el texto literal
  `keyboard_arrow_right` encima del label.
- `dashboard/theme.py` — `css()` relee `theme.css` cuando cambia su
  mtime. Antes era una constante de módulo y, como Streamlit cachea los
  módulos entre reruns, editar el CSS no hacía nada hasta reiniciar el
  servidor.

## Ataques: deteccion blind time-based

`attacks/vectors/sql.py` y `cmd.py` tienen un refuerzo blind que mide
latencia (CTE recursivo SQLite / ping encadenado). Solo corre cuando
`attacker.fast` es False (la demo manual), nunca en e2e/fast, para no
ralentizar la suite. Tras el parche no hay delay (query parametrizada /
regex IP), asi que el time-based tampoco dispara: el cierre se mantiene.

## Ataques: evasion y profundidad de impacto

- `attacks/mutations.py` — motor de evasion. `mutate(payload, perfil)`
  deriva variantes (encoding, doble encoding, mayúsculas alternadas,
  comentarios SQL, entidades HTML, `....//`, null byte). Cada
  transformación está documentada contra el tipo de filtro que la
  motiva. Se aplica como SEGUNDA ola, solo cuando `attacker.fast` es
  False, porque cuesta una petición por variante.
- `attacks/exploit.py` — escalada POSTERIOR a la confirmación: convierte
  "existe" en "esto obtuve" (SSTI → SECRET_KEY, path → código fuente y
  credenciales, IDOR → cuántos registros ajenos, SQLi → extracción).
  Corre solo tras un hallazgo ya confirmado, así que **no puede
  introducir falsos positivos**; si no consigue nada, el hallazgo se
  reporta igual. `attach()` nunca toca `success`.

Regla al ampliar un ataque: medir con `python -m lab.validation --full`.
La matriz de confusión debe seguir dando **FP = 0**. Ampliar la
detección sin esa comprobación es como se cuelan los falsos positivos.

## Criterios de exito: lecciones ya pagadas

Cuatro criterios laxos marcaban como vulnerable a un objetivo
correctamente parcheado. Están fijados en `tests/test_fp_criteria.py`;
no relajarlos:

- **cmd** — el formulario re-pinta el payload HTML-escapado (`&` →
  `&amp;`), así que borrar solo la forma cruda dejaba el token del propio
  payload. Se quitan todas las variantes del eco (`_echo_variants`).
- **redirect** — `"evil.example.com" in location` matchea aunque el host
  vaya dentro del path propio (`/%5C/evil...`). Hay que resolver el
  Location con `urljoin` y comparar el host, como hace el navegador.
- **rce** — recuperar el archivo subido es el comportamiento normal de
  cualquier gestor de archivos. Lo que prueba ejecución es que la RUTA
  SERVIDA conserve extensión ejecutable; el fix renombra a `<uuid>.jpg`.
- **xss_reflected** — un payload URL-encodeado se refleja intacto porque
  no tiene `<` que escapar. Al enviar variantes de evasión hay que exigir
  el markup ORIGINAL en la respuesta.

## Rendimiento: nunca usar `localhost` como target

En Windows `localhost` resuelve primero a `::1`; los targets bindean
`0.0.0.0` (solo IPv4), así que cada conexión intenta IPv6, espera a que
expire (~2 s) y recién entonces cae a `127.0.0.1`. Medido: **2.03 s vs
0.01 s por petición, 200x**, y lo paga CADA request del motor.

`lab.target_policy.normalize()` reescribe `localhost` a `127.0.0.1` y se
aplica en `CMSAttacker.__init__`, `run_recon`, `run_fuzzer`,
`run_all_chains`, `lab/reset.py`, `lab/validation.py` y el selector de
target del dashboard. Al agregar un punto de entrada nuevo, normaliza
ahí también. Efecto medido: e2e de 15 min a 80 s, ataque medio de 5.80 s
a 0.66 s (RNF-05 pasa de incumplirse a cumplirse con holgura).

## Convenciones

- Tema visual: paleta neutra (greys cálidos, severidades desaturadas).
  Cyan #00f0ff, magenta y demás neones quedaron fuera.
- Tipografía: Inter para UI, JetBrains Mono para código.
- Idioma de UI: español. Logs internos: inglés breve.
- Severidad: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`.
- OWASP: `A01:2021`. CWE: `CWE-89`.

## Compatibilidad de API

`AttackResult` y `SecurityAnalysis` son dataclasses con defaults — los
campos nuevos van al final.

API que usa el dashboard:

```
CMSAttacker(url, target_file=...)
    .run_all_attacks()
    .run_attack_by_name(key)
    .get_summary()
    .security_posture_score()
    .health_check()

LLMSecurityAnalyzer(api_key=None)   # alias: GPTSecurityAnalyzer
    .analyze_vulnerability(result)
    .apply_patch(file_path, vuln, fix, project_root=None)
    .generate_report(analyses, output_file=None)

lab.persistence
    init_db, save_run, list_runs, get_run, delete_run,
    posture_evolution, save_patch, list_patches,
    update_patch_verification, mitigation_rate,
    save_baseline, list_baselines, global_stats, reset_db

lab.exporters
    export_results_json/csv, export_analyses_json/csv, export_markdown
```

## Tests

```bash
pytest                       # unitarios (rápido, ~10s)
pytest -m slow               # e2e: levanta el CMS y verifica que los
                             # parches cierran los ataques (~80s)
python -m lab.validation --reps 3   # medición del Capítulo IV (~80s)
```

Los e2e y el arnés de validación mutan `cms/app.py` / `tienda_kirby/app.py`
mientras corren y los restauran al final. No lanzarlos en paralelo entre
sí ni con `pytest`: los tests que leen el archivo vivo
(`test_catalog`, `test_snapshots`, `test_patch_applies_catalog_fixes`)
fallarían con el target en fase parcheada.

El test `test_e2e_patch_closes.py` aplica los 12 fixes a una copia de
`cms/app.py`, valida el AST, levanta el CMS parcheado en :5051 y
verifica que los ataques CRITICAL/HIGH ya no funcionan. Restaura el
archivo original al final.

Si modificas `cms/app.py`, los patrones de `lab/vulns/*.py` pueden
quedar desincronizados. Regéneralos con el script de extracción
documentado en el README o re-corre el test e2e para detectarlo.

Si agregas una vulnerabilidad nueva: actualiza solo
`lab/catalog.py::VULNERABILITIES`. El attacker, el analyzer fallback,
el dashboard y los tests se derivan de ahí.

## Persistencia

DB del lab: `cybersec_cms_lab/database/lab_history.db`. Distinta de la
del CMS (`cms/database/cms.db`). Ambas se auto-crean.

```
runs(id, ts, target, total, hits, posture, duration_ms, summary_json)
hits(id, run_id, attack_type, severity, owasp, cwe, payload, evidence_json)
patches(id, ts, vuln_name, file_path, success, before, after,
        attack_key, owasp, cvss, source, backup_path, verified)
baselines(id, ts, target, posture, label)
```

En `patches`, `source` es `ai` | `fallback` (de dónde salió el fix),
`backup_path` es el respaldo que exige RNF-09, y `verified` es NULL
hasta que el re-ataque posterior cierra el ciclo (RF-07): 1 = mitigado,
0 = sigue abierta. `mitigation_rate()` solo cuenta parches aplicados y
verificados. `init_db()` migra bases viejas con ALTER TABLE.

## Ports

- 5000 — CMS Flask
- 8000 — Tienda Kirby
- 8501 — Streamlit dashboard

## Cómo no ayudar

- No agregar vulnerabilidades fuera de OWASP Top 10.
- No quitar `apply_patch` el backup automático ni la validación AST.
- No relajar los criterios de éxito de los ataques (cuidan los falsos
  positivos).
- No reintroducir vocabulario tipo "kill chain", "AUTO-PWN",
  "FORENSICS", "NEON" ni emojis en logs/UI.
