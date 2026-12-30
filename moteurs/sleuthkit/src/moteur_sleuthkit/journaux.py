"""Sort de l'image les journaux de Windows et des serveurs web, pour les moteurs qui les analysent.

Le nom et le contenu viennent de la preuve : aucun chemin de l'image ne sert à écrire."""

import hashlib
import re
import shutil
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

WINDOWS = re.compile(r"/Windows/System32/winevt/Logs/([^/:]+\.evtx)", re.IGNORECASE)
# Le journal des accès d'Apache, de nginx, de Tomcat ou d'IIS, archives comprises, sous ses noms
# usuels. Un nom libre (« boutique.log ») n'est pris que dans le dossier de journaux du serveur.
WEB = re.compile(
    r"/(?:[^:]{0,1000}/)?(?:"
    r"(?:[^/:]{1,100}[._-])?access[._-]?log(?:[._-][\w.-]{1,60})?"
    r"|(?:[^/:]{1,100}[._-])?access(?:[._-][\w-]{1,40})?\.log(?:\.[\w.-]{1,40})?"
    r"|W3SVC\d{1,12}/[^/:]{1,100}\.log"
    r"|log/(?:nginx|apache2?|httpd|lighttpd)/(?![^/]*error)[^/:]{1,100}[._]log(?:[._-][\w.-]{1,60})?"
    r")",
    re.IGNORECASE,
)
# Le contenu d'un fichier NTFS, l'entrée d'un autre système, d'un disque UDF ou d'un cliché.
CONTENU = re.compile(r"\d+(?:-128-\d+)?|udf-\d+|cliche\d+-\d+")
JOURNAUX_MAX = 2000
RESERVE = 2 * 1024**3
BLOC = 1024 * 1024
# Copie le contenu d'une entrée du système de fichiers dans un fichier. Faux si la lecture échoue.
Copier = Callable[[str, int, Path], bool]


@dataclass(frozen=True)
class Genre:
    """Une sorte de journaux : où elle se trouve, et l'archive qui la range."""

    type: str
    archive: str
    chemin: re.Pattern


GENRES = (
    Genre("journal_windows", "journaux-windows.zip", WINDOWS),
    Genre("journal_web", "journaux-web.zip", WEB),
)


@dataclass
class Extraction:
    constats: list[dict] = field(default_factory=list)
    manquants: int = 0


def _est_un_journal(constat: dict, genre: Genre) -> bool:
    d = constat["donnees"]
    return (
        constat["type"] == "fichier_disque"
        and d["nature"] == "fichier"
        and not d["efface"]
        and bool(d["octets"])
        and genre.chemin.fullmatch(d["chemin"]) is not None
        and CONTENU.fullmatch(d["entree"]) is not None
    )


def _nommer(constat: dict, genre: Genre, pris: set[str]) -> str:
    """Un nom d'archive lisible, unique et sans caractère spécial."""
    d = constat["donnees"]
    chemin = d["chemin"]
    # Les journaux web s'appellent presque tous « access.log » : leur dossier les distingue.
    court = chemin.rpartition("/")[2] if genre.type == "journal_windows" else chemin[1:][-150:]
    court = re.sub(r"[^\w .%()@+-]", "_", court)
    nom = f"volume-{d['partition']}/{court}"
    while nom in pris:
        base, point, extension = nom.rpartition(".")
        nom = f"{base}_{point}{extension}"
    pris.add(nom)
    return nom


def extraire(
    genre: Genre, fichiers: Iterable[dict], copier: Copier, bruts: Path, travail: Path
) -> Extraction:
    """Range les journaux dans une archive. La même image rend toujours la même archive."""
    extraction, pris = Extraction(), set()
    travail.mkdir(exist_ok=True)
    provisoire, archive = travail / "journal", travail / genre.archive
    with zipfile.ZipFile(archive, "w") as z:
        for constat in fichiers:
            if not _est_un_journal(constat, genre):
                continue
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
            nom, empreinte = _nommer(constat, genre, pris), hashlib.sha256()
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
                "type": genre.type, "date": None, "type_date": None,
                "sources": constat["sources"],
                "donnees": {
                    "chemin": d["chemin"], "nom": nom, "octets": provisoire.stat().st_size,
                    "sha256": empreinte.hexdigest(), "partition": d["partition"],
                    "entree": d["entree"],
                },
            })  # fmt: skip
    if extraction.constats:
        archive.rename(bruts / genre.archive)
    return extraction
