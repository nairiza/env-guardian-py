import html
import os

from ..models import AuditReport


def export_html(report: AuditReport, output_path: str) -> str:
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    rows = []
    for f in report.findings:
        sev = html.escape(f.severity)
        loc = f"L{f.line}" if f.line > 0 else "SCHEMA"
        rows.append(
            f"<tr>"
            f"<td><span class='badge {sev.lower()}'>{sev}</span></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><code>{html.escape(f.key)}</code></td>"
            f"<td>{loc}</td>"
            f"<td>{html.escape(f.message)}<div class='rec'>{html.escape(f.recommendation)}</div></td>"
            f"</tr>"
        )

    table_body = "\n".join(rows) if rows else (
        "<tr><td colspan='5' class='empty'>Sin hallazgos de seguridad detectados.</td></tr>"
    )

    page = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>env-guardian-py | Reporte de Auditoria</title>
<style>
  :root {{
    --bg-1: #161826;
    --bg-2: #23263d;
    --glass: rgba(255, 255, 255, 0.08);
    --border: rgba(200, 210, 235, 0.2);
    --text: #eef1f8;
    --muted: #b4bdd4;
    --accent: #a799e8;
    --bluegray: #8ea8c3;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: 'Segoe UI', system-ui, sans-serif;
    background: radial-gradient(circle at top left, #2f2a4a, var(--bg-1) 55%), var(--bg-2);
    color: var(--text);
    min-height: 100vh;
    padding: 2rem 1.25rem;
  }}
  .container {{ max-width: 1080px; margin: 0 auto; display: grid; gap: 1.5rem; }}
  .glass {{
    background: var(--glass);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 1.5rem;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28);
  }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; }}
  h1 {{ font-size: 1.5rem; letter-spacing: 0.4px; }}
  .sub {{ color: var(--muted); font-size: 0.9rem; margin-top: 0.25rem; }}
  .sha {{
    font-family: Consolas, monospace;
    font-size: 0.78rem;
    color: var(--bluegray);
    background: rgba(0, 0, 0, 0.25);
    padding: 0.5rem 0.75rem;
    border-radius: 10px;
    word-break: break-all;
  }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; }}
  .metric {{ text-align: center; }}
  .metric .label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.8px; }}
  .metric .val {{ font-size: 1.85rem; font-weight: 700; margin-top: 0.35rem; color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 0.85rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--bluegray); font-weight: 600; text-transform: uppercase; font-size: 0.78rem; }}
  .rec {{ color: var(--muted); font-size: 0.82rem; margin-top: 0.3rem; }}
  .badge {{
    display: inline-block; padding: 0.22rem 0.55rem; border-radius: 999px;
    font-size: 0.75rem; font-weight: 700;
  }}
  .critical {{ background: rgba(239, 68, 68, 0.25); color: #fca5a5; }}
  .high {{ background: rgba(249, 115, 22, 0.25); color: #fdba74; }}
  .medium {{ background: rgba(234, 179, 8, 0.25); color: #fde047; }}
  .low {{ background: rgba(142, 168, 195, 0.25); color: #cbd5e1; }}
  .empty {{ text-align: center; color: #86efac; padding: 1.5rem; }}
  @media (max-width: 768px) {{
    .grid {{ grid-template-columns: repeat(2, 1fr); }}
    table, thead, tbody, th, td, tr {{ display: block; }}
    thead {{ display: none; }}
    tr {{ margin-bottom: 1rem; border: 1px solid var(--border); border-radius: 12px; padding: 0.5rem; }}
    td {{ border: none; padding: 0.35rem 0.5rem; }}
  }}
</style>
</head>
<body>
  <main class="container">
    <section class="glass">
      <header>
        <div>
          <h1>env-guardian-py | Auditoria de Configuracion</h1>
          <div class="sub">Archivo: {html.escape(report.target_file)} &bull; {html.escape(report.audited_at)}</div>
        </div>
        <div class="sha">SHA-256: {html.escape(report.sha256)}</div>
      </header>
    </section>

    <section class="grid">
      <div class="glass metric"><div class="label">Score</div><div class="val">{report.score}/100</div></div>
      <div class="glass metric"><div class="label">Riesgo</div><div class="val">{html.escape(report.risk_level)}</div></div>
      <div class="glass metric"><div class="label">Variables</div><div class="val">{report.total_keys}</div></div>
      <div class="glass metric"><div class="label">Hallazgos</div><div class="val">{len(report.findings)}</div></div>
    </section>

    <section class="glass">
      <table>
        <thead>
          <tr><th>Severidad</th><th>Regla</th><th>Clave</th><th>Ubicacion</th><th>Detalle y Recomendacion</th></tr>
        </thead>
        <tbody>
          {table_body}
        </tbody>
      </table>
    </section>
  </main>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as handle:
        handle.write(page)
    return output_path