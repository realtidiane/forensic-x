"""Lit une image, brute ou E01, comme un seul fichier, pour les lecteurs écrits ici."""

import io
from pathlib import Path

import pyewf


class _Fenetre(io.RawIOBase):
    """Une partie d'une image, qui se lit comme un fichier.."""

    def __init__(self, source: object, debut: int, octets: int) -> None:
        self._source, self._debut, self._octets, self._place = source, debut, octets, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, place: int, depuis: int = 0) -> int:
        self._place = max(place + {0: 0, 1: self._place, 2: self._octets}[depuis], 0)
        return self._place

    def tell(self) -> int:
        return self._place

    def get_size(self) -> int:
        """Demandé par les bibliothèques de lecture des volumes."""
        return self._octets

    def read(self, octets: int | None = -1) -> bytes:
        reste = max(self._octets - self._place, 0)
        octets = reste if octets is None or octets < 0 else min(octets, reste)
        if not octets:
            return b""
        self._source.seek(self._debut + self._place)
        lu = self._source.read(octets)
        self._place += len(lu)
        return lu

    def readinto(self, tampon: bytearray) -> int:
        lu = self.read(len(tampon))
        tampon[: len(lu)] = lu
        return len(lu)


def ouvrir(copie: Path, debut: int = 0) -> _Fenetre:
    """À partir de l'octet « debut »."""
    with copie.open("rb") as f:
        e01 = f.read(3) == b"EVF"
    if e01:
        source = pyewf.handle()
        source.open(pyewf.glob(str(copie)))
        taille = source.get_media_size()
    else:
        source = copie.open("rb")
        taille = copie.stat().st_size
    return _Fenetre(source, debut, max(taille - debut, 0))
