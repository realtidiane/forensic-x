"""Repère les journaux coupés ou illisibles, que Plaso lit en partie ou passe sans rien dire."""

import shutil
import struct
import zipfile
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from .echange import Echec

SIGNATURE = b"ElfFile\0"
SIGNATURE_BLOC = b"ElfChnk\0"
BLOC_ENTETE = 4096
BLOC = 65536


def _entier(f: BinaryIO) -> bool:
    """Vrai si tous les blocs annoncés par l'en-tête sont là."""
    entete = f.read(BLOC_ENTETE)
    if len(entete) < BLOC_ENTETE or not entete.startswith(SIGNATURE):
        return False
    return all(
        len(bloc := f.read(BLOC)) == BLOC and bloc.startswith(SIGNATURE_BLOC)
        for _ in range(struct.unpack_from("<H", entete, 42)[0])
    )


def douteux(copie: Path) -> list[str]:
    if not zipfile.is_zipfile(copie):
        with copie.open("rb") as f:
            return [] if _entier(f) else [copie.name]
    trouves = []
    with zipfile.ZipFile(copie) as archive:
        for fiche in archive.infolist():
            if fiche.is_dir() or not fiche.filename.lower().endswith(".evtx"):
                continue
            try:
                with archive.open(fiche) as f:
                    entier = _entier(f)
            except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile):
                entier = False
            if not entier:
                trouves.append(fiche.filename.lstrip("/"))
    return trouves


def rendre_visible(copie: Path, travail: Path) -> Path:
    """Rend l'archive à lire. Plaso ignore sans rien dire les fichiers d'un dossier que l'archive
    ne déclare pas, ce que beaucoup d'outils omettent : il lit alors une copie qui les déclare."""
    if not zipfile.is_zipfile(copie):
        return copie
    try:
        with zipfile.ZipFile(copie) as archive:
            noms = archive.namelist()
        dossiers = {
            f"{parent}/" for nom in noms for parent in PurePosixPath(nom).parents
            if str(parent) not in (".", "/")
        }  # fmt: skip
        absents = sorted(dossiers - set(noms))
        if not absents:
            return copie
        cible = travail / "archive.zip"
        shutil.copyfile(copie, cible)
        with zipfile.ZipFile(cible, "a") as archive:
            for dossier in absents:
                archive.writestr(zipfile.ZipInfo(dossier), b"")
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as e:
        raise Echec("L'archive est abîmée ou trop grosse pour être ouverte.") from e
    return cible
