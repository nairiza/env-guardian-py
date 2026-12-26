import re
from typing import List, Tuple

from .entropy import is_high_entropy_secret, shannon_entropy
from .models import EnvEntry, Finding, Severity

SECRET_PATTERNS: List[Tuple[str, str, re.Pattern, str]] = [
    (
        "SECRET_AWS_KEY",
        Severity.CRITICAL,
        re.compile(r"AKIA[0-9A-Z]{16}"),
        "Clave de acceso AWS expuesta en texto plano.",
    ),
    (
        "SECRET_GITHUB_TOKEN",
        Severity.CRITICAL,
        re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
        "Token personal de GitHub detectado.",
    ),
    (
        "SECRET_PRIVATE_KEY",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Clave privada incrustada en variable de entorno.",
    ),
    (
        "SECRET_JWT_TOKEN",
        Severity.HIGH,
        re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "Token JWT hardcodeado detectado.",
    ),
    (
        "SECRET_DB_URI_PASS",
        Severity.HIGH,
        re.compile(r"(postgres|postgresql|mysql|mongodb)(\+srv)?://[^:\s]+:[^@\s]+@"),
        "Cadena de conexion a base de datos con credenciales embebidas.",
    ),
]

SENSITIVE_KEY_WORDS = ("SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "PRIVATE_KEY", "AUTH")
WEAK_VALUES = {"1234", "123456", "admin", "password", "secret", "root", "test", "qwerty", "pass"}


def evaluate_entries(entries: List[EnvEntry]) -> List[Finding]:
    findings: List[Finding] = []

    for entry in entries:
        key_upper = entry.key.upper()
        matched_pattern = False

        for rule_id, severity, pattern, msg in SECRET_PATTERNS:
            if pattern.search(entry.value):
                matched_pattern = True
                findings.append(Finding(
                    rule_id=rule_id,
                    severity=severity,
                    key=entry.key,
                    line=entry.line,
                    message=msg,
                    recommendation="Rotar credencial y cargarla desde un gestor seguro de secretos."
                ))

        if any(word in key_upper for word in SENSITIVE_KEY_WORDS):
            if not entry.value:
                findings.append(Finding(
                    rule_id="SENSITIVE_EMPTY_VALUE",
                    severity=Severity.LOW,
                    key=entry.key,
                    line=entry.line,
                    message=f"Variable sensible '{entry.key}' sin valor asignado.",
                    recommendation="Asignar un valor seguro o eliminar la variable si no se usa."
                ))
            elif entry.value.lower() in WEAK_VALUES:
                findings.append(Finding(
                    rule_id="SENSITIVE_WEAK_SECRET",
                    severity=Severity.HIGH,
                    key=entry.key,
                    line=entry.line,
                    message=f"Valor debil o predecible detectado en '{entry.key}'.",
                    recommendation="Reemplazar por un secreto aleatorio de alta entropia (>= 24 caracteres)."
                ))
            elif not matched_pattern and is_high_entropy_secret(entry.value):
                ent = shannon_entropy(entry.value)
                findings.append(Finding(
                    rule_id="HIGH_ENTROPY_SECRET",
                    severity=Severity.HIGH,
                    key=entry.key,
                    line=entry.line,
                    message=f"Posible secreto real en '{entry.key}' (entropia={ent:.2f}).",
                    recommendation="Verificar que este archivo este en .gitignore y rotar si fue subido."
                ))

        if key_upper == "DEBUG" and entry.value.lower() in ("true", "1", "yes", "on"):
            findings.append(Finding(
                rule_id="CONFIG_DEBUG_ENABLED",
                severity=Severity.MEDIUM,
                key=entry.key,
                line=entry.line,
                message="Modo DEBUG habilitado.",
                recommendation="Desactivar DEBUG=false antes de desplegar a produccion."
            ))

    return findings