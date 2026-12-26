# env-guardian-py

Auditor CLI **offline-first** y **cero dependencias externas** en Python puro para archivos `.env`.

## Caracteristicas
- **Parser defensivo:** reporta lineas malformadas, claves invalidas y duplicados con numero de linea exacto.
- **Deteccion de secretos:** patrones de credenciales (AWS, GitHub, JWT, Private Keys, DB URIs), contraseñas debiles y entropia de Shannon.
- **Validacion de esquema:** compara `.env` contra `.env.example` para detectar claves faltantes o no documentadas.
- **Auditoria SHA-256:** calcula la huella criptografica del archivo auditado.
- **Reportes offline:** consola estructurada, exportacion JSON y dashboard HTML glassmorphic responsivo.

## Uso rapido

    python -m env_guardian samples/.env.demo --example samples/.env.example --json reports/audit.json --html reports/dashboard.html --min-score 80 --strict

## Ejecutar pruebas

    python -m unittest discover -s tests -v