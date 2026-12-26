# Changelog

## [1.0.0] - 2026-12-25
### Added
- Parser defensivo para archivos `.env` con soporte para comillas, `export` y deteccion de lineas malformadas o duplicadas.
- Analisis de entropia de Shannon y catalogo de reglas para secretos expuestos (AWS, GitHub, JWT, claves privadas, URIs con credenciales y contraseñas debiles).
- Comparador de esquemas entre `.env` y `.env.example`.
- Auditoria de integridad criptografica SHA-256 sobre el archivo evaluado.
- Exportador JSON estructurado y dashboard HTML offline con diseño glassmorphic responsivo.
- CLI con banderas `--example`, `--json`, `--html`, `--min-score` y `--strict`.
- Suite de pruebas unitarias e integracion con `unittest`.