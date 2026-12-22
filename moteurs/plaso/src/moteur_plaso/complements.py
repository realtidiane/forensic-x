"""Lit les enregistrements qu'un défaut de Plaso écarte alors qu'ils sont intacts.

Plaso demande le numéro et le niveau d'un événement comme des nombres. Quand Windows les a écrits en
texte, la demande échoue et l'enregistrement entier est perdu. Son XML, lui, reste lisible.

La liste vient des avertissements de Plaso : refaire ses demandes ne donne pas toujours les mêmes
échecs, car la bibliothèque garde un état entre deux enregistrements.

Usage : python -m moteur_plaso.complements COPIE CHRONOLOGIE.PLASO
Écrit une ligne JSON par enregistrement écarté ; `xml` vaut null s'il ne se lit pas non plus.
"""

import io
import json
import re
import sys
import zipfile
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path

import pyevtx
from plaso.storage import factory

ECARTE = re.compile(r"unable to parse event record: (\d+) with error")
JOURNAL_MAX = 1024**3


def lister(chronologie: Path) -> dict[str, list[int]]:
    """Journal, vide si la copie est elle-même le journal, et rang des enregistrements écartés."""
    lecteur = factory.StorageFactory.CreateStorageReaderForFile(str(chronologie))
    ecartes = defaultdict(list)
    for avertissement in lecteur.GetAttributeContainers("extraction_warning"):
        if m := ECARTE.match(avertissement.message):
            chemin = avertissement.path_spec
            seul = chemin.type_indicator == "OS"
            ecartes["" if seul else chemin.location.lstrip("/")].append(int(m[1]))
    return ecartes


def _ouvrir(copie: Path, journal: str) -> io.BytesIO:
    if not journal:
        return io.BytesIO(copie.read_bytes())
    with zipfile.ZipFile(copie) as archive:
        fiche = next(f for f in archive.infolist() if f.filename.lstrip("/") == journal)
        if fiche.file_size > JOURNAL_MAX:
            raise ValueError("Journal trop gros.")
        return io.BytesIO(archive.read(fiche))


def lire(copie: Path, ecartes: dict[str, list[int]]) -> Iterator[dict]:
    for journal, rangs in ecartes.items():
        evtx = pyevtx.file()
        try:
            evtx.open_file_object(_ouvrir(copie, journal))
        except (OSError, ValueError, StopIteration, zipfile.BadZipFile, NotImplementedError):
            continue
        for rang in rangs:
            ligne = {"journal": journal or copie.name, "rang": rang, "ecrit_le": None, "xml": None}
            try:
                enregistrement = evtx.get_record(rang)
                ligne["xml"] = enregistrement.get_xml_string()
                ligne["ecrit_le"] = enregistrement.get_written_time().isoformat()
            except (OSError, ValueError, OverflowError):
                pass
            yield ligne


if __name__ == "__main__":
    for ligne in lire(Path(sys.argv[1]), lister(Path(sys.argv[2]))):
        print(json.dumps(ligne))
