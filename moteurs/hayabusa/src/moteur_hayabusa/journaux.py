"""Prépare les journaux à analyser. Une archive est une preuve : son contenu peut être piégé."""

import struct
import zipfile
from pathlib import Path, PurePosixPath

from .echange import Echec

SIGNATURE = b"ElfFile\0"
BLOC_ENTETE = 4096
BLOC = 65536
FICHIERS_MAX = 5000
TAILLE_MAX = 20 * 1024**3
NOM_MAX = 200


def preparer(copie: Path, travail: Path) -> dict[str, str]:
    """Place les journaux dans `travail`. Rend le nom d'origine de chaque dossier numéroté."""
    travail.mkdir()
    with copie.open("rb") as f:
        signature = f.read(len(SIGNATURE))
    if signature == SIGNATURE:
        (travail / "0001").mkdir()
        (travail / "0001" / "journal.evtx").symlink_to(copie)
        return {"0001": copie.name}
    if not zipfile.is_zipfile(copie):
        raise Echec("Ce n'est ni un journal Windows .evtx, ni une archive .zip qui en contient.")
    try:
        return _extraire(copie, travail)
    except (zipfile.BadZipFile, NotImplementedError, EOFError, OSError, ValueError) as e:
        raise Echec("L'archive est abîmée ou son format n'est pas pris en charge.") from e


def _extraire(copie: Path, travail: Path) -> dict[str, str]:
    noms, reste = {}, TAILLE_MAX
    with zipfile.ZipFile(copie) as archive:
        journaux = [
            m for m in archive.infolist() if not m.is_dir() and m.filename.lower().endswith(".evtx")
        ]
        if not journaux:
            raise Echec("L'archive ne contient aucun journal .evtx.")
        if len(journaux) > FICHIERS_MAX:
            raise Echec(f"L'archive contient plus de {FICHIERS_MAX} journaux.")
        if any(m.flag_bits & 1 for m in journaux):
            raise Echec("L'archive est protégée par un mot de passe.")
        for numero, membre in enumerate(journaux, 1):
            # Le nom vient de l'archive : il ne sert jamais de chemin.
            dossier = travail / f"{numero:04}"
            dossier.mkdir()
            noms[dossier.name] = str(PurePosixPath(membre.filename))[-NOM_MAX:]
            with archive.open(membre) as source, (dossier / "journal.evtx").open("xb") as cible:
                # La taille annoncée peut mentir : seuls les octets écrits comptent.
                while bloc := source.read(1024 * 1024):
                    reste -= len(bloc)
                    if reste < 0:
                        raise Echec("L'archive décompressée dépasse 20 Go.")
                    cible.write(bloc)
    return noms


def probleme(journal: Path) -> str | None:
    """Repère un journal illisible ou coupé, ce qu'Hayabusa ne dit pas toujours."""
    taille = journal.stat().st_size
    with journal.open("rb") as f:
        entete = f.read(128)
    if taille < BLOC_ENTETE or not entete.startswith(SIGNATURE):
        return "illisible"
    blocs = struct.unpack_from("<H", entete, 42)[0]
    return "coupé" if taille < BLOC_ENTETE + blocs * BLOC else None
