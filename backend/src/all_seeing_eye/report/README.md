# PDF-Berichte

- `reportgenerator.py`: Berichtsdaten und KI-Zusammenfassung erstellen und in der DB speichern.
- `reportpdf.py`: gespeicherte Berichtsdaten als PDF darstellen.
- `templates/report.html`: Jinja2-Vorlage mit Aufbau und Beschriftungen.
- `templates/report.css`: Farben, Abstände, Tabellen und Drucklayout.
- `templates/assets/`: Logo, eingebettete Schriften und Lizenzdateien.

HTML und CSS können unabhängig vom Python-Code angepasst werden. Kurze Berichte
passen auf eine A4-Seite, längere Texte werden automatisch umgebrochen.
Alle Layoutressourcen werden lokal geladen.

Im Backend-Verzeichnis:

```bash
uv run python -m all_seeing_eye.report.reportpdf --demo --output /tmp/report_demo.pdf
uv run python -m all_seeing_eye.report.reportpdf 10 --output /data/reports/job_10/report.pdf
```

Der zweite Aufruf liest den vorhandenen Report über `repository.get_report(10)`.
Falls keiner existiert, muss zuerst `ReportGenerator().generate(10)` laufen.
Die gespeicherte Zusammenfassung wird wiederverwendet; kein neuer Ollama-Aufruf.

Neue Berichte enthalten einen vollständigen Stand aus Zusammenfassung,
Statistik, Analysen, Job-Status und Erstellungszeit. Die Job-Queue übergibt den
vorgesehenen Abschlussstatus, bevor sie den Job nach der Berichtserstellung
abschließt. Der Generator verwendet die zentrale Ollama-Konfiguration.

Ältere Berichte ohne gespeicherte Analysen werden in der PDF entsprechend
gekennzeichnet. Aktuelle DB-Analysen und Statusangaben werden nicht nachträglich
mit einer historischen Zusammenfassung vermischt.

Wenn Berichtsdaten bereits vorliegen:

```python
from all_seeing_eye.report.reportpdf import save_report_pdf, render_report_pdf

pdf_path = save_report_pdf(report_content, "/data/reports/job_10/report.pdf")
pdf_bytes = render_report_pdf(report_content)
```

Ohne `--output` wird `$REPORTS_DIR/job_<id>/report.pdf` verwendet, sonst
`~/reports/job_<id>/report.pdf`. Bestehende Zieldateien werden atomar ersetzt.
Die Zuordnung des PDF-Pfads in der Datenbank bleibt Aufgabe des Aufrufers.
Für dauerhafte PDFs muss der gewählte Zielordner als Volume eingebunden sein.

Python-Abhängigkeiten und Linux-Systembibliotheken stehen in pyproject.toml
beziehungsweise Dockerfile. Nach diesen Änderungen muss das Backend-Image neu
gebaut werden, bevor die PDF-Erstellung im bestehenden Container verfügbar ist.

Der Scanner begrenzt Ziele standardmäßig auf 4096 Adressen. `TargetParser`
akzeptiert bei Bedarf einen anderen ausdrücklich gewählten `max_targets`-Wert.
