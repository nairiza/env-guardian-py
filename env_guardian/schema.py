from typing import List

from .models import EnvEntry, Finding, Severity


def compare_with_example(
    target_entries: List[EnvEntry],
    example_entries: List[EnvEntry],
) -> List[Finding]:
    findings: List[Finding] = []
    target_keys = {e.key for e in target_entries}
    example_keys = {e.key for e in example_entries}

    for entry in example_entries:
        if entry.key not in target_keys:
            findings.append(Finding(
                rule_id="SCHEMA_MISSING_KEY",
                severity=Severity.HIGH,
                key=entry.key,
                line=0,
                message=f"Variable requerida '{entry.key}' presente en .env.example pero ausente en .env.",
                recommendation="Declarar la variable faltante en el archivo .env objetivo."
            ))

    for entry in target_entries:
        if entry.key not in example_keys:
            findings.append(Finding(
                rule_id="SCHEMA_EXTRA_KEY",
                severity=Severity.LOW,
                key=entry.key,
                line=entry.line,
                message=f"Variable '{entry.key}' no documentada en .env.example.",
                recommendation="Documentar la clave en .env.example sin valores reales."
            ))

    return findings