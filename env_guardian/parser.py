import re
from typing import List, Set, Tuple

from .models import EnvEntry, Finding, Severity

VALID_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def parse_env_file(path: str) -> Tuple[List[EnvEntry], List[Finding]]:
    entries: List[EnvEntry] = []
    findings: List[Finding] = []
    seen_keys: Set[str] = set()

    with open(path, "r", encoding="utf-8-sig") as handle:
        lines = handle.readlines()

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if stripped.startswith("export "):
            stripped = stripped[7:].strip()

        if "=" not in stripped:
            findings.append(Finding(
                rule_id="PARSE_MALFORMED_LINE",
                severity=Severity.MEDIUM,
                key="<line>",
                line=idx,
                message="Linea malformada sin separador '='.",
                recommendation="Corregir formato a CLAVE=VALOR o comentar con '#'."
            ))
            continue

        key_part, val_part = stripped.split("=", 1)
        key = key_part.strip()
        value = _strip_quotes(val_part.strip())

        if not VALID_KEY_RE.match(key):
            findings.append(Finding(
                rule_id="PARSE_INVALID_KEY",
                severity=Severity.MEDIUM,
                key=key or "<empty>",
                line=idx,
                message=f"Nombre de variable invalido: '{key}'.",
                recommendation="Usar solo letras, numeros y guion bajo sin iniciar con numero."
            ))
            continue

        if key in seen_keys:
            findings.append(Finding(
                rule_id="PARSE_DUPLICATE_KEY",
                severity=Severity.MEDIUM,
                key=key,
                line=idx,
                message=f"Variable duplicada '{key}'; sobreescribe una definicion previa.",
                recommendation="Eliminar definiciones repetidas para evitar ambiguedad."
            ))
        seen_keys.add(key)

        entries.append(EnvEntry(key=key, value=value, line=idx, raw_line=raw.rstrip("\r\n")))

    return entries, findings