import argparse
import sys
from typing import List, Optional

from .engine import AuditEngine
from .models import Severity
from .reporters.console_reporter import format_console_report
from .reporters.html_reporter import export_html
from .reporters.json_reporter import export_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="env-guardian-py",
        description="Auditor defensivo offline para archivos .env con SHA-256.",
    )
    parser.add_argument("target", help="Ruta al archivo .env a auditar.")
    parser.add_argument("--example", help="Ruta opcional a .env.example para validar esquema.")
    parser.add_argument("--json", dest="json_out", help="Ruta para exportar reporte JSON.")
    parser.add_argument("--html", dest="html_out", help="Ruta para exportar dashboard HTML.")
    parser.add_argument("--min-score", type=int, default=0, help="Puntaje minimo aceptable (0-100).")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Devuelve codigo de salida 1 si hay hallazgos CRITICAL/HIGH o score menor a --min-score.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    engine = AuditEngine()
    try:
        report = engine.audit(args.target, args.example)
    except FileNotFoundError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    print(format_console_report(report))

    if args.json_out:
        export_json(report, args.json_out)
        print(f"[OK] Reporte JSON guardado en: {args.json_out}")

    if args.html_out:
        export_html(report, args.html_out)
        print(f"[OK] Dashboard HTML guardado en: {args.html_out}")

    has_severe = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in report.findings)
    if args.strict and (has_severe or report.score < args.min_score):
        return 1
    if report.score < args.min_score:
        return 1
    return 0