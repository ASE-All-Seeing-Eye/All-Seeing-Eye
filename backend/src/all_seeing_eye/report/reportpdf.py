"""Gespeicherte ASE-Berichte mit Jinja2 und WeasyPrint als PDF ausgeben.

Layout: templates/report.html und templates/report.css neben dieser Datei.
Logo und Schriften: templates/assets/. Kein Netzwerkabruf für Layoutressourcen.

Im Backend-Verzeichnis:
    uv run python -m all_seeing_eye.report.reportpdf 10 --output /data/reports/job_10/report.pdf
    uv run python -m all_seeing_eye.report.reportpdf --demo --output /tmp/report_demo.pdf

Das Modul liest vorhandene Berichte. Es erzeugt keine neue KI-Zusammenfassung
und schreibt weder Berichtsdaten noch PDF-Pfade in die Datenbank.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape


JOB_ID = 10
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _format_date(value: Any) -> str:
    if not value:
        return "-"
    try:
        date = value if isinstance(value, datetime) else datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
    except ValueError:
        return str(value)
    if date.tzinfo is not None:
        return date.astimezone(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
    return date.strftime("%d.%m.%Y %H:%M")

def _prepare_report(report: dict) -> dict:
    """Optionale Felder ergänzen, ohne die übergebenen Daten zu verändern."""
    if not isinstance(report, dict) or "job_id" not in report:
        raise ValueError("Ein Report-Dictionary mit job_id ist erforderlich.")
    data = dict(report)
    for key in ("target", "job_status", "created_at"):
        data[key] = data.get(key) or "-"
    summary = data.get("summary")
    if isinstance(summary, dict):
        data.setdefault("statistics", summary.get("statistics") or {})
        data["summary"] = summary.get("text") or "Keine Zusammenfassung vorhanden."
    else:
        data["summary"] = summary or "Keine Zusammenfassung vorhanden."
    analyses = data.get("analyses") or []
    findings = data.get("findings") or []
    for name, items in (("analyses", analyses), ("findings", findings)):
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise ValueError(f"{name} muss eine Liste von Dictionaries sein.")
    data["analyses"] = [
        {"id": "-", "device_id": "-", "method": "-", "status": "-", "error_message": None, **item}
        for item in analyses
    ]
    finding_defaults = {
        "id": "-", "analysis_id": "-", "device_id": "-", "title": "Finding",
        "category": "-", "detected_by": "-", "description": "", "reason": "",
        "recommendation": "", "evidence": "",
    }
    data["findings"] = []
    for item in findings:
        finding = {**finding_defaults, **item}
        severity = str(item.get("severity", "")).strip().upper()
        if severity not in SEVERITIES:
            raise ValueError(f"Unbekannter Schweregrad: {severity}")
        finding["severity"] = severity
        finding["long_content"] = sum(
            len(str(finding.get(key) or ""))
            for key in ("description", "reason", "recommendation", "evidence")
        ) > 1600
        data["findings"].append(finding)
    counts = Counter(item["severity"] for item in data["findings"])
    statistics = dict(data.get("statistics") or {})
    statistics.setdefault("analysis_count", len(analyses))
    statistics.setdefault(
        "devices_with_analyses",
        len({a.get("device_id") for a in analyses if a.get("device_id") not in (None, "-")})
        if analyses else statistics.get("analysed_device_count", "-"),
    )
    statistics.setdefault("finding_count", len(findings))
    provided_counts = statistics.get("by_severity") or {}
    statistics["by_severity"] = {key: provided_counts.get(key, counts[key]) for key in SEVERITIES}
    data["statistics"] = statistics
    return data

def _demo_report() -> dict:
    """Synthetische Daten entsprechend der gewünschten Layoutvorlage."""
    return {
        "job_id": 10, "target": "10.50.20.1", "job_status": "finished",
        "created_at": "2026-12-01T10:00:00+00:00",
        "summary": "Demo mit Beispieldaten. TCP 443 war offen, die Verbindung zu TCP 22 wurde abgelehnt. Zwei Analysen der Beispielkonfiguration ergaben zwei Findings zu Verwaltungszugang und TLS.",
        "analyses": [
            {"id": 101, "device_id": 12, "method": "rules", "status": "finished"},
            {"id": 102, "device_id": 12, "method": "ai", "status": "finished"},
        ],
        "findings": [
            {
                "id": 1, "analysis_id": 101, "device_id": 12, "severity": "HIGH",
                "title": "Verwaltungszugriff zu breit freigegeben", "category": "Zugriffskontrolle", "detected_by": "rules",
                "description": "Die Beispielkonfiguration beschränkt die Quellnetze für die Verwaltung nicht.",
                "reason": "Der Verwaltungsdienst ist aus mehr Netzen erreichbar als erforderlich.",
                "recommendation": "Verwaltungszugriff auf das Management-VLAN begrenzen.",
                "evidence": "allowed_source_networks: any",
            },
            {
                "id": 2, "analysis_id": 102, "device_id": 12, "severity": "MEDIUM",
                "title": "Veraltete TLS-Version aktiviert", "category": "Verschlüsselung", "detected_by": "ai",
                "description": "Die Beispielkonfiguration erlaubt TLS 1.0.",
                "reason": "Ältere TLS-Versionen erfüllen heutige Sicherheitsanforderungen oft nicht.",
                "recommendation": "Veraltete TLS-Versionen deaktivieren und Client-Kompatibilität prüfen.",
                "evidence": "tls_min_version: TLSv1.0",
            },
        ],
    }


def render_report_html(report: dict, *, template_dir: str | Path | None = None) -> str:
    """Berichtstexte automatisch escapen und die separate Jinja2-Vorlage füllen."""
    templates = Path(template_dir or TEMPLATE_DIR).resolve()
    environment = Environment(
        loader=FileSystemLoader(str(templates)),
        autoescape=select_autoescape(["html", "xml"]),
        undefined=StrictUndefined,
    )
    environment.filters["report_date"] = _format_date
    return environment.get_template("report.html").render(
        report=_prepare_report(report),
        logo_uri=(templates / "assets/ase-logo.png").as_uri(),
        severities=SEVERITIES,
    )


def render_report_pdf(report: dict, *, template_dir: str | Path | None = None) -> bytes:
    """PDF-Bytes aus Berichtsdaten zurückgeben, ohne DB- oder KI-Aufruf."""
    templates = Path(template_dir or TEMPLATE_DIR).resolve()
    for filename in (
        "report.html", "report.css", "assets/ase-logo.png",
        "assets/fonts/Oxanium-Variable.ttf", "assets/fonts/Tomorrow-Bold.ttf",
    ):
        if not (templates / filename).is_file():
            raise FileNotFoundError(f"Benötigte Report-Datei fehlt: {templates / filename}")

    from weasyprint import CSS, HTML
    from weasyprint.text.fonts import FontConfiguration

    font_config = FontConfiguration()
    return HTML(
        string=render_report_html(report, template_dir=templates),
        base_url=templates.as_uri() + "/",
    ).write_pdf(
        stylesheets=[CSS(filename=str(templates / "report.css"), font_config=font_config)],
        font_config=font_config,
    )


def save_report_pdf(
    report: dict, output_path: str | Path, *, template_dir: str | Path | None = None,
) -> Path:
    """PDF atomar schreiben und den absoluten Dateipfad zurückgeben."""
    pdf = render_report_pdf(report, template_dir=template_dir)
    output = Path(output_path).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, suffix=".pdf.tmp", delete=False) as file:
            temporary_path = Path(file.name)
            file.write(pdf)
        temporary_path.replace(output)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
    return output


def _get_repository():
    # Rendering und Demo brauchen keine Datenbankkonfiguration.
    from all_seeing_eye.database import repository
    return repository


def load_report_for_job(job_id: int) -> dict:
    """Gespeicherten Berichtsstand laden, ohne aktuelle Analysedaten zuzumischen.

    Ältere Berichte ohne Analyse-/Status-Snapshot werden ausdrücklich markiert.
    Zusammenfassung und Statistik werden auch bei ihnen unverändert übernommen.
    """
    if job_id < 1:
        raise ValueError("Die Job-ID muss positiv sein.")
    repository = _get_repository()
    saved = repository.get_report(job_id)
    if saved is None:
        raise ValueError(
            f"Job {job_id} hat noch keinen Bericht. Zuerst ReportGenerator().generate(job_id) ausführen."
        )
    raw_content = saved["content"]
    content = json.loads(raw_content) if isinstance(raw_content, str) else raw_content
    if not isinstance(content, dict) or content.get("job_id") != job_id:
        raise ValueError("Gespeicherter Berichtsinhalt und Job-ID passen nicht zusammen.")
    content = dict(content)
    content.setdefault("job_status", "Nicht im Bericht gespeichert")
    content.setdefault("created_at", saved.get("created_at"))
    if "analyses" not in content:
        content["analyses"] = []
        content["analysis_snapshot_missing"] = True
    return content


def generate_pdf_for_job(job_id: int, output_path: str | Path | None = None) -> Path:
    """Vorhandenen Job-Bericht in eine PDF-Datei umwandeln."""
    report = load_report_for_job(job_id)
    if output_path is None:
        folder = Path(os.environ.get("REPORTS_DIR", Path.home() / "reports"))
        output_path = folder / f"job_{job_id}" / "report.pdf"
    return save_report_pdf(report, output_path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job_id", nargs="?", type=int, default=JOB_ID)
    parser.add_argument("--output", type=Path, help="Zieldatei der PDF")
    parser.add_argument("--demo", action="store_true", help="Layout mit Beispieldaten ohne DB testen")
    args = parser.parse_args()
    if args.demo:
        path = save_report_pdf(_demo_report(), args.output or Path.cwd() / "report_demo.pdf")
    else:
        if args.job_id < 1:
            parser.error("Die Job-ID muss positiv sein.")
        path = generate_pdf_for_job(args.job_id, args.output)
    print(f"PDF erstellt: {path}")


if __name__ == "__main__":
    main()
