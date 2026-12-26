from ..models import AuditReport


def format_console_report(report: AuditReport) -> str:
    lines = [
        "=" * 64,
        "  ENV-GUARDIAN-PY | AUDITORIA DE SEGURIDAD .ENV",
        "=" * 64,
        f"  Archivo   : {report.target_file}",
        f"  Esquema   : {report.example_file or 'No especificado'}",
        f"  SHA-256   : {report.sha256}",
        f"  Fecha     : {report.audited_at}",
        f"  Variables : {report.total_keys}",
        f"  Score     : {report.score}/100  |  Riesgo: {report.risk_level}",
        "-" * 64,
    ]

    if not report.findings:
        lines.append("  [OK] No se detectaron hallazgos de seguridad.")
    else:
        lines.append(f"  Hallazgos detectados ({len(report.findings)}):")
        for idx, f in enumerate(report.findings, start=1):
            loc = f"L{f.line}" if f.line > 0 else "SCHEMA"
            lines.append(f"  {idx:02d}. [{f.severity}] ({f.rule_id}) {f.key} @ {loc}")
            lines.append(f"      -> {f.message}")
            lines.append(f"      Accion: {f.recommendation}")

    lines.append("=" * 64)
    return "\n".join(lines)