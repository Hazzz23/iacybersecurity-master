# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- Documentación de proyecto: `README`, `LICENSE` (MIT), `CONTRIBUTING`,
  `SECURITY`, `.env.example` y diagrama de arquitectura.
- Integración continua (GitHub Actions): tests rápidos + lint + bandit.
- Configuración de tooling: `ruff`, `black`, `mypy`, `pre-commit`.
- Score de confianza por hallazgo en los ataques (`confidence`),
  mostrado en el log del dashboard (chip `conf:` para medium/low).
- Verificación automática del parche (`verify_patch_closes`): tras
  aplicar un fix se espera el reload de Flask y se re-lanza el ataque
  puntual para confirmar que ya no funciona. Expuesto en el tab Parches.
- Mapeo recon: versión de software del header `Server`/`X-Powered-By`
  → CVEs conocidos (tabla curada estática `attacks/cve_map.py`).
- Reporte PDF ejecutivo de hallazgos (`reportlab`, opcional).
- Modo guiado: walkthrough de 5 pasos con niveles de dificultad
  (Principiante/Intermedio/Avanzado).
- Fuzzer: pausa configurable entre requests y soporte de `robots.txt`
  (politeness).

### Changed
- Reducción de falsos positivos en `fuzzer`, `vectors/sql`,
  `vectors/cmd` y `recon` (baseline-aware, medianas para time-based,
  reflejo en contexto ejecutable, regex de leaks endurecidas).
- Dashboard: las 12 pestañas se agrupan en 4 secciones (Operación,
  Análisis, Pentest, Config) con sub-pestañas.

### Fixed
- Regex de `filesystem-path-leak` en recon: exigía doble backslash y
  nunca matcheaba un stack trace real de Windows.
