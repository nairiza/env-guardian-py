from datetime import datetime, timezone
import os
from typing import Optional

from .hasher import compute_file_sha256
from .models import AuditReport
from .parser import parse_env_file
from .rules import evaluate_entries
from .schema import compare_with_example
from .scorer import calculate_score


class AuditEngine:
    def audit(self, env_path: str, example_path: Optional[str] = None) -> AuditReport:
        if not os.path.isfile(env_path):
            raise FileNotFoundError(f"Archivo objetivo no encontrado: {env_path}")

        sha256 = compute_file_sha256(env_path)
        entries, findings = parse_env_file(env_path)
        findings.extend(evaluate_entries(entries))

        if example_path:
            if not os.path.isfile(example_path):
                raise FileNotFoundError(f"Archivo ejemplo no encontrado: {example_path}")
            example_entries, _ = parse_env_file(example_path)
            findings.extend(compare_with_example(entries, example_entries))

        score, risk_level = calculate_score(findings)
        audited_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        return AuditReport(
            target_file=env_path,
            example_file=example_path,
            sha256=sha256,
            total_keys=len(entries),
            score=score,
            risk_level=risk_level,
            audited_at=audited_at,
            findings=findings,
        )