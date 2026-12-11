# Política de seguridad

## Naturaleza del proyecto

Este repositorio contiene **código deliberadamente vulnerable** con
fines educativos (CMS Flask y tienda "Kirby"). Las vulnerabilidades en
`cms/app.py` y `tienda_kirby/app.py` son **intencionales** y no deben
reportarse como fallos: son el material de estudio.

## Qué SÍ reportar

- Fallos en el **tooling** (attacker, patcher, dashboard, fuzzer,
  recon) que produzcan resultados incorrectos o falsos positivos.
- Que un fix del catálogo **no cierre** realmente su vulnerabilidad.
- Fugas accidentales de secretos reales en el repo.

## Cómo reportar

Abrí un issue (o privado si es sensible) describiendo el problema y
cómo reproducirlo. No publiques credenciales reales.

## Uso responsable

El lab corre en `localhost`. No lo uses para atacar sistemas de
terceros: es ilegal y contrario al propósito del proyecto.
