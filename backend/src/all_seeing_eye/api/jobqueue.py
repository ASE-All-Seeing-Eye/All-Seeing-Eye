import ipaddress
import logging
import threading
from contextlib import asynccontextmanager

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from all_seeing_eye.analysis.analyzer import analyze_collection
from all_seeing_eye.collector.collector import ConfigCollector, ConnectionSettings
from all_seeing_eye.collector.repository import CollectionRepository, to_target, vendor_key
from all_seeing_eye.collector.run import COMMANDS, load_credentials
from all_seeing_eye.constants import ParseStatus, Status
from all_seeing_eye.database import repository
from all_seeing_eye.database.models import Job
from all_seeing_eye.database.session import SessionFactory
from all_seeing_eye.parser.ingest import process_collection, resolve_connections
from all_seeing_eye.report.reportgenerator import ReportGenerator
from all_seeing_eye.scanner.networkscanner import DeviceProbe, NetworkScanner, TargetParser

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/jobqueue", tags=["Job-Queue"])

ANZAHL_ARBEITER = 2
MAX_ADRESSEN = 256
ALLE_GERAETE = "Alle bekannten Geräte"
LAB_GERAETE = [
    ("FGT-01", "fortinet", "10.50.20.1"),
    ("N9K-01", "cisco", "10.50.10.11"),
    ("N9K-02", "cisco", "10.50.10.12"),
    ("CAT-01", "cisco", "10.50.10.21"),
    ("CAT-02", "cisco", "10.50.10.22"),
]

aktiv = {}
stopp = threading.Event()
speicher_sperre = threading.Lock()


class StartAnfrage(BaseModel):
    ziel: str | None = None


@asynccontextmanager
async def lebenszyklus(app):
    stopp.clear()
    for nummer in range(ANZAHL_ARBEITER):
        threading.Thread(target=arbeiter, name=f"arbeiter-{nummer + 1}", daemon=True).start()
    yield
    stopp.set()
    for job_id in list(aktiv):
        repository.set_job_status(job_id, Status.FAILED, "Server wurde während der Verarbeitung beendet")


@router.post("/start")
def job_starten(anfrage: StartAnfrage):
    ziel = (anfrage.ziel or "").strip()
    if ziel:
        ziel_pruefen(ziel)
    return {"job_id": repository.create_job(ziel or ALLE_GERAETE)}


@router.get("/status")
def job_status():
    wartend = sorted(job["id"] for job in repository.list_jobs() if job["status"] == Status.PENDING)
    laufend = dict(sorted(aktiv.items()))
    auftraege = [{"job_id": job_id, "status": Status.RUNNING, "schritt": schritt} for job_id, schritt in laufend.items()]
    auftraege += [{"job_id": job_id, "status": Status.PENDING, "schritt": "Wartet"} for job_id in wartend if job_id not in laufend]
    erster = auftraege[0] if auftraege else {"job_id": None, "schritt": None}
    return {
        "laeuft": bool(auftraege),
        "job_id": erster["job_id"],
        "schritt": erster["schritt"],
        "auftraege": auftraege,
    }


def ziel_pruefen(ziel: str) -> None:
    try:
        if "/" in ziel and ipaddress.IPv4Network(ziel, strict=False).num_addresses > MAX_ADRESSEN:
            raise ValueError("zu groß")
        anzahl = len(TargetParser().parse_targets(ziel))
    except ValueError:
        anzahl = 0
    if not 1 <= anzahl <= MAX_ADRESSEN:
        raise HTTPException(
            status_code=422,
            detail=f"Ungültiges Ziel '{ziel}'. Erlaubt sind z. B. 10.50.10.11, 10.50.10.11-22 oder 10.50.10.0/24",
        )


def arbeiter() -> None:
    while not stopp.is_set():
        try:
            job_id = repository.get_next_pending_job()
            if job_id is None:
                stopp.wait(1)
            else:
                ablauf(job_id)
        except Exception:
            logger.exception("Arbeiter: unerwarteter Fehler")
            stopp.wait(5)


def ablauf(job_id: int) -> None:
    aktiv[job_id] = "Wird gestartet"
    try:
        status, meldung = verarbeiten(job_id)
    except (Exception, SystemExit) as e:
        logger.exception("Job %s abgebrochen", job_id)
        status, meldung = Status.FAILED, str(e) or type(e).__name__
    try:
        if not stopp.is_set():
            repository.set_job_status(job_id, status, meldung)
    finally:
        aktiv.pop(job_id, None)


def verarbeiten(job_id: int) -> tuple[Status, str | None]:
    aktiv[job_id] = "Netzwerk wird gescannt"
    geraete = erkennen(job_id)

    aktiv[job_id] = "Konfigurationen werden von den Geräten geholt"
    collections, probleme = sammeln(job_id, geraete)

    aktiv[job_id] = "Ausgaben werden ausgewertet"
    collections = je_geraet("Parser", auswerten, collections, probleme)
    with speicher_sperre:
        resolve_connections()

    aktiv[job_id] = "Konfigurationen werden analysiert"
    collections = je_geraet("Analyse", analyze_collection, collections, probleme)

    if not collections:
        return Status.FAILED, "; ".join(probleme)

    aktiv[job_id] = "Bericht wird erstellt"
    try:
        ReportGenerator().generate(
            job_id,
            job_status=Status.PARTIAL if probleme else Status.OK,
        )
    except Exception as e:
        logger.exception("Bericht: Job %s fehlgeschlagen", job_id)
        probleme.append(f"Bericht konnte nicht erstellt werden: {e}")

    return (Status.PARTIAL if probleme else Status.OK), "; ".join(probleme) or None


def je_geraet(name: str, funktion, collections: dict[int, str], probleme: list[str]) -> dict[int, str]:
    erfolgreich = {}
    for collection_id, geraet in collections.items():
        try:
            funktion(collection_id)
            erfolgreich[collection_id] = geraet
        except Exception as e:
            logger.exception("%s: Collection %s fehlgeschlagen", name, collection_id)
            probleme.append(f"{name} {geraet}: {e}")
    return erfolgreich


def erkennen(job_id: int) -> list[tuple[str, str, str]]:
    if repository.get_job(job_id)["target"] == ALLE_GERAETE:
        return LAB_GERAETE
    scan_id = NetworkScanner(DeviceProbe(), TargetParser()).scan(job_id)
    gefunden = {str(host["ip_address"]) for host in repository.get_hosts_of_scan(scan_id)}
    geraete = [geraet for geraet in LAB_GERAETE if geraet[2] in gefunden]
    if not geraete:
        raise ValueError("Im angegebenen Ziel wurde kein bekanntes Gerät gefunden")
    return geraete


def sammeln(job_id: int, auswahl: list[tuple[str, str, str]]) -> tuple[dict[int, str], list[str]]:
    credentials = load_credentials()
    with speicher_sperre:
        for name, hersteller, ip in auswahl:
            os_type = "nxos" if name.startswith("N9K") else None
            repository.create_or_update_device(management_ip=ip, hostname=name, vendor=hersteller, os_type=os_type)

    ips = {ip for _, _, ip in auswahl}
    with SessionFactory() as session:
        repo = CollectionRepository(session)
        geraete = {str(d.management_ip): d for d in repo.devices() if str(d.management_ip) in ips}
        ziele = [to_target(d, credentials[vendor_key(d.vendor)]) for d in geraete.values()]
        collector = ConfigCollector(max_workers=5, settings=ConnectionSettings(retries=1, retry_delay=2))
        ergebnisse = collector.collect_many(ziele, COMMANDS)

        with speicher_sperre:
            job = session.get(Job, job_id)
            gespeichert = [repo.save_result(job, geraete[e.host], e) for e in ergebnisse]
            session.commit()

        erfolgreich, fehler = {}, []
        for collection in gespeichert:
            name = collection.device.hostname or str(collection.device.management_ip)
            if collection.status == Status.FAILED:
                fehler.append(f"{name}: {collection.error_message}")
            else:
                erfolgreich[collection.id] = name
        return erfolgreich, fehler


def auswerten(collection_id: int) -> None:
    with speicher_sperre:
        process_collection(collection_id)
    configuration = repository.get_configuration_of_collection(collection_id)
    if configuration and configuration["parse_status"] == ParseStatus.PENDING:
        raise ValueError("Gerätetyp nicht erkannt")
