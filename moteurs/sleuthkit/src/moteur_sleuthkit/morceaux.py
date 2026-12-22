"""Rassemble une image E01 en plusieurs morceaux, déposée dans une archive .zip.

FTK Imager découpe par défaut une image en morceaux de 1,5 Go : .E01, .E02, et ainsi de suite.
L'archive est une preuve : son contenu peut être piégé."""

import re
import shutil
import zipfile
from pathlib import Path, PurePosixPath

from .echange import Echec

MORCEAU = re.compile(r"\.e(\d\d)$", re.IGNORECASE)
RESERVE = 2 * 1024**3
BLOC = 1024 * 1024


def preparer(copie: Path, travail: Path) -> Path:
    """Rend le fichier à ouvrir. The Sleuth Kit trouve lui-même les morceaux suivants."""
    with copie.open("rb") as f:
        if f.read(4) != b"PK\x03\x04":
            return copie
    try:
        with zipfile.ZipFile(copie) as archive:
            return _extraire(archive, travail)
    except (zipfile.BadZipFile, NotImplementedError, EOFError, ValueError) as e:
        raise Echec("L'archive est abîmée ou son format n'est pas pris en charge.") from e


def _trier(archive: zipfile.ZipFile) -> dict[int, zipfile.ZipInfo]:
    """Les morceaux d'une seule image, complets et dans l'ordre."""
    morceaux: dict[int, zipfile.ZipInfo] = {}
    images = set()
    for membre in archive.infolist():
        if not membre.is_dir() and (m := MORCEAU.search(membre.filename)):
            images.add(MORCEAU.sub("", PurePosixPath(membre.filename).name).lower())
            if int(m[1]) in morceaux:
                raise Echec("L'archive contient plusieurs images. Déposez-les une par une.")
            morceaux[int(m[1])] = membre
    if not morceaux:
        raise Echec("L'archive ne contient aucune image .E01. Une image brute se dépose sans .zip.")
    if len(images) > 1:
        raise Echec("L'archive contient plusieurs images. Déposez-les une par une.")
    if absents := set(range(1, max(morceaux) + 1)) - set(morceaux):
        noms = ", ".join(f".E{n:02}" for n in sorted(absents)[:10])
        raise Echec(f"Il manque des morceaux de l'image : {noms}.")
    if any(m.flag_bits & 1 for m in morceaux.values()):
        raise Echec("L'archive est protégée par un mot de passe.")
    return dict(sorted(morceaux.items()))


def _extraire(archive: zipfile.ZipFile, travail: Path) -> Path:
    morceaux = _trier(archive)
    travail.mkdir()
    # La taille annoncée peut mentir : seuls les octets écrits comptent.
    reste = shutil.disk_usage(travail).free - RESERVE
    for numero, membre in morceaux.items():
        # Le nom vient de l'archive : il ne sert jamais de chemin.
        cible = travail / f"image.E{numero:02}"
        with archive.open(membre) as source, cible.open("xb") as f:
            while bloc := source.read(BLOC):
                reste -= len(bloc)
                if reste < 0:
                    raise Echec("Il n'y a pas assez de place sur le serveur pour ouvrir l'image.")
                f.write(bloc)
    return travail / "image.E01"
