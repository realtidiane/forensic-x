"""Lit les clichés instantanés de Windows (« versions précédentes », « points de restauration »).

Windows garde de temps en temps l'état d'un volume. On y retrouve un fichier effacé depuis, ou son
contenu d'avant. Seuls les fichiers absents ou différents aujourd'hui sont rendus, dans une liste au
format de `fls -m`. L'entrée « cliche2-1234 » est l'entrée 1234 du deuxième cliché."""

import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pyfsntfs
import pyvshadow

from .image import ouvrir

ENTREE = re.compile(r"cliche(\d+)-(\d+)")
CLICHES_MAX = 64
ENTREES_MAX = 5_000_000
FICHIERS_MAX = 100_000
NOM = 0x30
EPOQUE = 11_644_473_600
BLOC = 1024**2
# Ce que Windows réécrit sans cesse, sans rien qui serve à une enquête.
BRUIT = re.compile(r"/(?:Windows/(?!System32/config/|System32/winevt/)|ProgramData/)", re.I)


@dataclass(frozen=True)
class Cliche:
    numero: int
    date: str
    fichiers: int
    # Faux si le cliché est abîmé ou trop gros.
    entier: bool


def _secondes(date: int | None) -> int:
    return max((date or 0) // 10**7 - EPOQUE, 0)


def _volume(copie: Path, octet: int) -> pyvshadow.volume:
    v = pyvshadow.volume()
    v.open_file_object(ouvrir(copie, octet))
    return v


def _chemin(e: pyfsntfs.file_entry) -> str | None:
    """Le chemin sous le nom long : NTFS garde aussi un nom court, « RESIGN~1.DOC »."""
    chemins = []
    for i in range(e.number_of_attributes):
        if e.get_attribute(i).attribute_type == NOM and (chemin := e.get_path_hint(i)):
            chemins.append(chemin)
    chemins.sort(key=lambda c: "~" in c.rpartition("\\")[2])
    return chemins[0].replace("\\", "/") if chemins else None


def _differents(ntfs: pyfsntfs.volume, actuels: dict) -> Iterator[tuple[int, str, object]]:
    for numero in range(min(ntfs.number_of_file_entries, ENTREES_MAX)):
        try:
            e = ntfs.get_file_entry(numero)
            if (
                not e.is_allocated() or e.has_directory_entries_index()
                or not e.has_default_data_stream() or not e.get_size()
            ):  # fmt: skip
                continue
            etat = (e.get_size(), _secondes(e.get_modification_time_as_integer()))
            if etat in actuels.get(numero, ()):
                continue
            chemin = _chemin(e)
        except OSError:
            continue
        # Les fichiers du système de fichiers lui-même ont les premières entrées.
        if chemin and numero > 26 and not BRUIT.match(chemin):
            yield numero, chemin, e


def lister(
    copie: Path, octet: int, actuels: dict, presents: set, sorties: Path, nom: str
) -> list[Cliche]:  # fmt: skip
    """Écrit une liste par cliché. « actuels » : taille et date des fichiers d'aujourd'hui ;
    « presents » : leurs chemins. Un fichier disparu depuis est noté comme effacé.

    Sans cliché, ou s'ils sont illisibles, ne rend rien."""
    try:
        volume = _volume(copie, octet)
        nombre = volume.number_of_stores
    except OSError:
        return []
    cliches = []
    for rang in range(min(nombre, CLICHES_MAX)):
        date, fichiers, entier = "", 0, True
        try:
            cliche = volume.get_store(rang)
            date = cliche.get_creation_time().replace(tzinfo=UTC).isoformat(timespec="seconds")
            ntfs = pyfsntfs.volume()
            ntfs.open_file_object(cliche)
            with (sorties / f"{nom}-{rang + 1}.body").open(
                "w", encoding="utf-8", errors="replace", newline="\n"
            ) as s:
                for numero, chemin, e in _differents(ntfs, actuels):
                    if fichiers == FICHIERS_MAX:
                        entier = False
                        break
                    dates = (
                        e.get_access_time_as_integer(), e.get_modification_time_as_integer(),
                        e.get_entry_modification_time_as_integer(),
                        e.get_creation_time_as_integer(),
                    )  # fmt: skip
                    parti = "" if chemin.lower() in presents else " (deleted)"
                    chemin = re.sub(r"[\r\n\x85\u2028\u2029]", " ", chemin)
                    s.write(
                        f"0|{chemin}{parti}|cliche{rang + 1}-{numero}|r/rrwxrwxrwx|0|0|"
                        f"{e.get_size()}|"
                        + "|".join(str(_secondes(d)) for d in dates) + "\n"
                    )  # fmt: skip
                    fichiers += 1
        except OSError:
            entier = False
        cliches.append(Cliche(rang + 1, date or datetime.now(UTC).isoformat(), fichiers, entier))
    return cliches


def extraire(copie: Path, octet: int, entree: str, cible: object) -> bool:
    """Écrit le contenu d'un fichier d'un cliché. Faux s'il est incomplet."""
    m = ENTREE.fullmatch(entree)
    ntfs = pyfsntfs.volume()
    ntfs.open_file_object(_volume(copie, octet).get_store(int(m[1]) - 1))
    e = ntfs.get_file_entry(int(m[2]))
    reste = e.get_size()
    while reste > 0:
        if not (bloc := e.read_buffer(min(BLOC, reste))):
            return False
        cible.write(bloc)
        reste -= len(bloc)
    return True


if __name__ == "__main__":
    # Remplace icat : python -m moteur_sleuthkit.cliches IMAGE OCTET ENTREE
    copie, octet, entree = sys.argv[1:]
    sys.exit(0 if extraire(Path(copie), int(octet), entree, sys.stdout.buffer) else 1)
