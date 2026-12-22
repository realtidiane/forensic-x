"""Vérifie qu'une capture est entière : sinon, les outils perdent des connexions sans le dire.

Ce fichier est le même dans les moteurs Zeek et Suricata.
"""

import shutil
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .echange import Echec

PCAP = {
    b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">",
}  # fmt: skip
SECTION = b"\x0a\x0d\x0d\x0a"
ORDRE = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
BLOCS_DE_PAQUET = {2, 3, 6}
PAQUET_MAX = 256 * 1024**2


@dataclass(frozen=True)
class Capture:
    paquets: int
    utile: int
    taille: int

    @property
    def entiere(self) -> bool:
        return self.utile == self.taille


def _pcap(f: BinaryIO, ordre: str, taille: int) -> Capture:
    lire = struct.Struct(ordre + "I").unpack_from
    paquets, position = 0, 24
    f.seek(position)
    while len(entete := f.read(16)) == 16:
        longueur = lire(entete, 8)[0]
        suivant = position + 16 + longueur
        if longueur > PAQUET_MAX or suivant > taille:
            break
        f.seek(longueur, 1)
        position = suivant
        paquets += 1
    return Capture(paquets, min(position, taille), taille)


def _pcapng(f: BinaryIO, taille: int) -> Capture:
    paquets, position, ordre = 0, 0, "<"
    f.seek(0)
    while len(entete := f.read(12)) == 12:
        if entete[:4] == SECTION:
            if entete[8:] not in ORDRE:
                break
            ordre = ORDRE[entete[8:]]
        genre, longueur = struct.unpack(ordre + "II", entete[:8])
        if longueur < 12 or longueur % 4 or position + longueur > taille:
            break
        f.seek(position + longueur - 4)
        if struct.unpack(ordre + "I", f.read(4))[0] != longueur:
            break
        position += longueur
        paquets += genre in BLOCS_DE_PAQUET
    return Capture(paquets, position, taille)


def examiner(copie: Path) -> Capture:
    taille = copie.stat().st_size
    with copie.open("rb") as f:
        signature = f.read(4)
        if signature in PCAP and taille >= 24:
            return _pcap(f, PCAP[signature], taille)
        if signature == SECTION:
            return _pcapng(f, taille)
    raise Echec("Ce n'est pas une capture réseau .pcap ou .pcapng.")


def preparer(copie: Path, capture: Capture, travail: Path) -> Path:
    """Rend un fichier que Zeek lira jusqu'au bout : la copie, ou sa partie entière."""
    travail.mkdir()
    lisible = travail / "capture"
    if capture.entiere:
        lisible.symlink_to(copie)
        return lisible
    shutil.copyfile(copie, lisible)
    with lisible.open("r+b") as f:
        f.truncate(capture.utile)
    return lisible
