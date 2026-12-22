"""Repère les journaux coupés ou illisibles, que Plaso lit en partie ou passe sans rien dire."""

import struct
import zipfile
from pathlib import Path
from typing import BinaryIO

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
