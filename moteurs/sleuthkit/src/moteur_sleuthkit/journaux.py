"""Sort de l'image les journaux Windows, et eux seuls, pour les moteurs qui les analysent.

Le nom et le contenu viennent de la preuve : aucun chemin de l'image ne sert à écrire."""

import hashlib
import re
import shutil
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

ARCHIVE = "journaux-windows.zip"
JOURNAL = re.compile(r"/Windows/System32/winevt/Logs/([^/:]+\.evtx)", re.IGNORECASE)
CONTENU = re.compile(r"\d+-128-\d+")
JOURNAUX_MAX = 2000
RESERVE = 2 * 1024**3
BLOC = 1024 * 1024
# Copie le contenu d'une entrée du système de fichiers dans un fichier. Faux si la lecture échoue.
Copier = Callable[[str, int, Path], bool]


@dataclass
class Extraction:
    constats: list[dict] = field(default_factory=list)
    manquants: int = 0


def _est_un_journal(constat: dict) -> bool:
    d = constat["donnees"]
    return (
        constat["type"] == "fichier_disque"
        and d["nature"] == "fichier"
        and not d["efface"]
        and bool(d["octets"])
        and JOURNAL.fullmatch(d["chemin"]) is not None
        and CONTENU.fullmatch(d["entree"]) is not None
    )


def _nommer(constat: dict, pris: set[str]) -> str:
    """Un nom d'archive lisible, unique et sans caractère spécial."""
    d = constat["donnees"]
    nom = re.sub(r"[^\w .%()@+-]", "_", JOURNAL.fullmatch(d["chemin"])[1])
    nom = f"volume-{d['partition']}/{nom}"
    while nom in pris:
        nom = f"{nom.removesuffix('.evtx')}_.evtx"
    pris.add(nom)
    return nom


def extraire(fichiers: Iterable[dict], copier: Copier, bruts: Path, travail: Path) -> Extraction:
    """Range les journaux dans une archive. La même image rend toujours la même archive."""
    extraction, pris = Extraction(), set()
    travail.mkdir(exist_ok=True)
    provisoire, archive = travail / "journal", travail / ARCHIVE
    with zipfile.ZipFile(archive, "w") as z:
        for constat in filter(_est_un_journal, fichiers):
            d = constat["donnees"]
            # Le journal, puis sa place dans l'archive.
            place = shutil.disk_usage(travail).free - RESERVE > 2 * d["octets"]
            if (
                len(pris) >= JOURNAUX_MAX
                or not place
                or not copier(d["entree"], d["partition"], provisoire)
            ):
                extraction.manquants += 1
                continue
            nom, empreinte = _nommer(constat, pris), hashlib.sha256()
            # Sans date : elle changerait l'empreinte de l'archive à chaque analyse.
            membre = zipfile.ZipInfo(nom)
            membre.compress_type = zipfile.ZIP_DEFLATED
            with (
                provisoire.open("rb") as source,
                z.open(membre, "w", force_zip64=True) as cible,
            ):
                while bloc := source.read(BLOC):
                    empreinte.update(bloc)
                    cible.write(bloc)
            extraction.constats.append({
                "type": "journal_windows", "date": None, "type_date": None,
                "sources": constat["sources"],
                "donnees": {
                    "chemin": d["chemin"], "nom": nom, "octets": provisoire.stat().st_size,
                    "sha256": empreinte.hexdigest(), "partition": d["partition"],
                    "entree": d["entree"],
                },
            })  # fmt: skip
    if extraction.constats:
        archive.rename(bruts / ARCHIVE)
    return extraction
