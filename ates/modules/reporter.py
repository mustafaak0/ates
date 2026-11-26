"""Combine outputs/*.json findings into Markdown + HTML reports."""
import html
import json
import pathlib
import time


def _md_value(value):
    if isinstance(value, list):
        shown = ", ".join(str(v) for v in value[:8])
        return shown + (" ..." if len(value) > 8 else "")
    if isinstance(value, dict):
        return f"<{len(value)} entries>"
    return str(value)


def _subject(data):
    return (data.get("target") or data.get("logfile")
            or data.get("log_file") or "")


def _section_md(data):
    title = data.get("module", "?")
    lines = [f"## {title} - {_subject(data)}" if _subject(data)
             else f"## {title}", ""]
    for key, value in data.items():
        if key == "module":
            continue
        lines.append(f"- **{key}**: {_md_value(value)}")
    return "\n".join(lines) + "\n"


HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ATES Report</title>
<style>
  body {{ background: #111; color: #ddd; font-family: 'Segoe UI', Arial, sans-serif;
         margin: 2rem auto; max-width: 900px; padding: 0 1rem; }}
  h1 {{ color: #e74c3c; border-bottom: 2px solid #e74c3c; padding-bottom: .3rem; }}
  h2 {{ color: #ff7675; margin-top: 1.6rem; }}
  li {{ font-family: Consolas, monospace; font-size: .9rem;
       word-break: break-all; list-style: none; }}
  .meta {{ color: #888; }}
</style>
</head>
<body>
<h1>ATES Report</h1>
<p class="meta">Generated {generated} - {count} source file(s) -
educational / authorized-lab use only</p>
{body}
</body>
</html>
"""


def run(outdir="outputs"):
    base = pathlib.Path(outdir)
    files = sorted(base.glob("*.json"))
    if not files:
        print(f"[-] No JSON result files found in {base}")
        return {"module": "report", "error": "no input files"}

    datasets = [json.loads(f.read_text(encoding="utf-8")) for f in files]
    now = time.strftime("%Y-%m-%d %H:%M:%S")

    md = ["# ATES Report", "", f"Generated: {now}", "",
          f"Sources: {len(files)} result file(s)", ""]
    for data in datasets:
        md.append(_section_md(data))
    md_path = base / "report.md"
    md_path.write_text("\n".join(md), encoding="utf-8")

    sections = []
    for data in datasets:
        items = "".join(
            f"<li><b>{html.escape(str(k))}</b>: "
            f"{html.escape(_md_value(v))}</li>"
            for k, v in data.items() if k != "module")
        sections.append(
            f"<section><h2>{html.escape(data.get('module', '?'))} - "
            f"{html.escape(str(_subject(data)))}</h2><ul>{items}</ul></section>")
    html_path = base / "report.html"
    html_path.write_text(
        HTML_PAGE.format(generated=now, count=len(files),
                         body="\n".join(sections)),
        encoding="utf-8")

    print(f"[+] Markdown : {md_path}")
    print(f"[+] HTML     : {html_path}")
    return {"module": "report", "sources": [f.name for f in files],
            "markdown": str(md_path), "html": str(html_path)}
