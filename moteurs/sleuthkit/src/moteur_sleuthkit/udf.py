"""Lecteur du format UDF des CD, des DVD et des Blu-ray, que The Sleuth Kit ne lit pas.

Un disque gravable ne se réécrit pas : chaque gravure ajoute un nouvel état à la suite, et les
fichiers « effacés » restent derrière. Ce lecteur parcourt chaque état, du plus récent au plus
ancien. Il écrit sa liste comme `fls -m`, et l'entrée d'un fichier est le secteur de sa fiche.

Norme : ECMA-167 et OSTA UDF. Tout vient de la preuve : tailles et renvois sont bornés."""

import re
import struct
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import BinaryIO

from .image import ouvrir

SECTEURS = (2048, 512, 4096)
FICHE_MAX = 1024**2
DOSSIER_MAX = 64 * 1024**2
FICHIERS_MAX = 500_000
ETATS_MAX = 500
PROFONDEUR_MAX = 100
PREFIXE = "udf-"
FICHES = (261, 266)
NOM_VIRTUEL, NOM_METADONNEES = b"*UDF Virtual Partition", b"*UDF Metadata Partition"


class PasUdf(Exception):
    """L'image n'est pas un volume UDF que ce lecteur sait suivre."""


@dataclass(frozen=True)
class Fiche:
    """La fiche d'un fichier ou d'un dossier, à un secteur de l'image."""

    secteur: int
    genre: int
    octets: int
    lu: int | None
    modifie: int | None
    cree: int | None
    change: int | None
    # Soit le contenu lui-même, soit ses morceaux : (partition, bloc, octets), None si vide.
    contenu: bytes | None
    morceaux: tuple[tuple[int | None, int, int], ...]

    @property
    def dossier(self) -> bool:
        return self.genre == 4

    @property
    def identite(self) -> tuple:
        """La même donnée garde sa place d'un état à l'autre, même si sa fiche est réécrite."""
        return self.genre, self.octets, self.morceaux or self.contenu


@dataclass
class Etat:
    """Le disque tel qu'une gravure l'a laissé."""

    vat: list[int] | None
    date: int | None
    fichiers: dict[str, Fiche] = field(default_factory=dict)


def _etiquette(bloc: bytes) -> int | None:
    """Le genre d'un descripteur, si sa somme de contrôle est juste."""
    if len(bloc) < 16 or struct.unpack_from("<H", bloc, 2)[0] not in (2, 3):
        return None
    if (sum(bloc[:4]) + sum(bloc[5:16])) & 255 != bloc[4]:
        return None
    return struct.unpack_from("<H", bloc)[0]


def _date(d: bytes) -> int | None:
    fuseau, annee, mois, jour, heure, minute, seconde = struct.unpack_from("<HhBBBBB", d)
    decalage = fuseau & 0xFFF
    decalage -= 0x1000 if decalage & 0x800 else 0
    try:
        date = datetime(annee, mois, jour, heure, minute, min(seconde, 59), tzinfo=UTC)
        # -2047 veut dire « fuseau inconnu ».
        date -= timedelta(minutes=decalage if abs(decalage) <= 1440 else 0)
        return max(int(date.timestamp()), 0) or None
    except (ValueError, OverflowError):
        return None


def _texte(d: bytes) -> str:
    """Un nom OSTA : 8 ou 254, une lettre par octet ; 16 ou 255, deux octets."""
    if not d:
        return ""
    if d[0] in (8, 254):
        return d[1:].decode("latin-1")
    return d[1:].decode("utf-16-be", "replace") if d[0] in (16, 255) else ""


def _dstring(d: bytes) -> str:
    return _texte(d[: d[-1]]).rstrip("\0") if d and d[-1] < len(d) else ""


class Volume:
    def __init__(self, f: BinaryIO) -> None:
        self.f = f
        self.taille = f.seek(0, 2)
        self.secteur = 0
        self.cartes: list[tuple[str, int]] = []
        self.partitions: dict[int, tuple[int, int]] = {}
        self.fsd: tuple[int, int, int] = (0, 0, 0)
        self.nom: str | None = None
        self.formate_le: int | None = None
        self.metadonnees: Fiche | None = None
        self._ouvrir()

    # --- Lecture de l'image ---

    def lire(self, secteur: int, octets: int | None = None) -> bytes:
        octets = self.secteur if octets is None else octets
        debut = secteur * self.secteur
        if secteur < 0 or debut >= self.taille:
            return b""
        self.f.seek(debut)
        return self.f.read(octets)

    @property
    def reinscrit(self) -> bool:
        """Vrai pour un disque dont chaque gravure laisse la précédente derrière elle."""
        return any(genre == "virtuelle" for genre, _ in self.cartes)

    @property
    def secteurs(self) -> int:
        return self.taille // self.secteur

    def _ouvrir(self) -> None:
        for taille in SECTEURS:
            self.secteur = taille
            ancres = (256, self.secteurs - 257, self.secteurs - 1, 512)
            for ancre in dict.fromkeys(a for a in ancres if a > 0):
                bloc = self.lire(ancre)
                if _etiquette(bloc) == 2:
                    self._volume(struct.unpack_from("<IIII", bloc, 16))
                    if self.partitions and self.cartes:
                        return
        raise PasUdf

    def _volume(self, etendues: tuple[int, int, int, int]) -> None:
        """Les descripteurs du volume : la suite principale, à défaut sa copie."""
        for octets, debut in (etendues[:2], etendues[2:]):
            for i in range(min(octets // self.secteur, 256)):
                bloc = self.lire(debut + i)
                genre = _etiquette(bloc)
                if genre == 1:
                    self.nom = _dstring(bloc[24:56]) or None
                    self.formate_le = _date(bloc[376:388])
                elif genre == 5:
                    numero = struct.unpack_from("<H", bloc, 22)[0]
                    self.partitions[numero] = struct.unpack_from("<II", bloc, 188)
                elif genre == 6:
                    self._logique(bloc)
                elif genre == 8:
                    break
            if self.partitions and self.cartes:
                return

    def _logique(self, bloc: bytes) -> None:
        octets, lbn, partition = struct.unpack_from("<IIH", bloc, 248)
        self.fsd = (octets, lbn, partition)
        nombre, ou = struct.unpack_from("<I", bloc, 268)[0], 440
        self.cartes = []
        for _ in range(min(nombre, 8)):
            if ou + 2 > len(bloc) or not bloc[ou + 1]:
                break
            carte = bloc[ou : ou + bloc[ou + 1]]
            ou += bloc[ou + 1]
            if carte[0] == 1 and len(carte) >= 6:
                self.cartes.append(("physique", struct.unpack_from("<H", carte, 4)[0]))
            elif carte[0] == 2 and len(carte) >= 40:
                nom = carte[5:28]
                numero = struct.unpack_from("<H", carte, 38)[0]
                if nom.startswith(NOM_VIRTUEL):
                    self.cartes.append(("virtuelle", numero))
                elif nom.startswith(NOM_METADONNEES):
                    self.cartes.append(("metadonnees", numero))
                    self.fiche_meta = struct.unpack_from("<I", carte, 40)[0]
                else:
                    self.cartes.append(("physique", numero))

    # --- Adresses ---

    def situer(self, partition: int, bloc: int, vat: list[int] | None) -> int | None:
        """Le secteur de l'image d'un bloc. La table virtuelle dit où il a été réécrit."""
        if partition >= len(self.cartes):
            return None
        genre, numero = self.cartes[partition]
        debut = self.partitions.get(numero, (None, 0))[0]
        if debut is None:
            return None
        if genre == "virtuelle":
            if not vat or bloc >= len(vat) or vat[bloc] == 0xFFFFFFFF:
                return None
            return debut + vat[bloc]
        if genre == "metadonnees":
            return self._dans_les_metadonnees(bloc, debut)
        return debut + bloc

    def _dans_les_metadonnees(self, bloc: int, debut: int) -> int | None:
        if self.metadonnees is None:
            self.metadonnees = self.fiche(debut + self.fiche_meta)
        reste = bloc * self.secteur
        for _, place, octets in self.metadonnees.morceaux if self.metadonnees else ():
            if reste < octets:
                return debut + place + reste // self.secteur
            reste -= octets
        return None

    # --- Fiches et contenus ---

    def fiche(self, secteur: int | None) -> Fiche | None:
        if secteur is None:
            return None
        bloc = self.lire(secteur)
        genre = _etiquette(bloc)
        if genre not in FICHES:
            return None
        large = genre == 266
        longueur_ea, longueur_ad = struct.unpack_from("<II", bloc, 208 if large else 168)
        debut = (216 if large else 176) + longueur_ea
        if debut + longueur_ad > len(bloc):
            return None
        zone = bloc[debut : debut + longueur_ad]
        octets = struct.unpack_from("<Q", bloc, 56)[0]
        dates = [_date(bloc[o : o + 12]) for o in ((80, 92, 116, 104) if large else (72, 84, 96))]
        dates += [None] * (4 - len(dates))
        forme = struct.unpack_from("<H", bloc, 34)[0] & 7
        contenu = zone[:octets] if forme == 3 else None
        morceaux = () if forme == 3 else tuple(self._morceaux(zone, forme, secteur))
        return Fiche(secteur, bloc[27], octets, dates[0], dates[1], dates[3], dates[2], contenu,
                     morceaux)  # fmt: skip

    def _morceaux(self, zone: bytes, forme: int, secteur: int) -> Iterator[tuple]:
        pas = 8 if forme == 0 else 16
        ou = suites = 0
        while ou + pas <= len(zone) and suites < 1000:
            brut, bloc = struct.unpack_from("<II", zone, ou)
            partition = struct.unpack_from("<H", zone, ou + 8)[0] if pas == 16 else None
            ou += pas
            etat, octets = brut >> 30, brut & 0x3FFFFFFF
            if not octets:
                return
            if etat == 3:
                # La liste continue dans un autre bloc.
                place = self.situer(partition or 0, bloc, None)
                suite = self.lire(place, min(octets, FICHE_MAX)) if place is not None else b""
                zone, ou, suites = suite[24:], 0, suites + 1
                continue
            yield (partition or 0) if etat == 0 else None, bloc, octets

    def contenu(self, fiche: Fiche, vat: list[int] | None = None) -> Iterator[bytes]:
        if fiche.contenu is not None:
            yield fiche.contenu
            return
        reste = fiche.octets
        for partition, bloc, octets in fiche.morceaux:
            octets = min(octets, reste)
            reste -= octets
            secteur = None if partition is None else self.situer(partition, bloc, vat)
            # Un morceau annoncé mais jamais gravé se lit comme des zéros.
            if secteur is not None:
                self.f.seek(secteur * self.secteur)
            while octets > 0:
                n = min(octets, FICHE_MAX)
                lu = self.f.read(n) if secteur is not None else bytes(n)
                if not lu:
                    return
                yield lu
                octets -= len(lu)

    def _court(self, fiche: Fiche, vat: list[int] | None, limite: int) -> bytes:
        if fiche.octets > limite:
            return b""
        return b"".join(self.contenu(fiche, vat))

    # --- États du disque ---

    def etats(self) -> list[Etat]:
        """Du plus ancien au plus récent. Sans table virtuelle, un disque n'a qu'un état."""
        if not self.reinscrit:
            etat = Etat(None, None)
            self._parcourir(etat)
            return [etat]
        trouves = []
        # La fiche d'une table virtuelle porte le genre 248.
        for secteur in range(self.secteurs):
            bloc = self.lire(secteur, 28)
            if _etiquette(bloc) in FICHES and bloc[27] == 248:
                trouves.append(secteur)
        etats = []
        for secteur in trouves[-ETATS_MAX:]:
            fiche = self.fiche(secteur)
            brut = self._court(fiche, None, 16 * 1024**2) if fiche else b""
            if len(brut) < 4:
                continue
            entete = struct.unpack_from("<H", brut)[0]
            # UDF 1.50 met la table d'abord ; UDF 2 met un en-tête de 152 octets et plus.
            corps = brut[entete:] if 152 <= entete <= len(brut) else brut[:-36]
            table = list(struct.unpack_from(f"<{len(corps) // 4}I", corps))
            etat = Etat(table, fiche.modifie)
            self._parcourir(etat)
            etats.append(etat)
        return etats

    def _parcourir(self, etat: Etat) -> None:
        _, bloc, partition = self.fsd
        secteur = self.situer(partition, bloc, etat.vat)
        fsd = self.lire(secteur) if secteur is not None else b""
        if _etiquette(fsd) != 256:
            return
        _, racine, partition = struct.unpack_from("<IIH", fsd, 400)
        pile = [("", self.fiche(self.situer(partition, racine, etat.vat)), 0)]
        vus: set[int] = set()
        while pile and len(etat.fichiers) < FICHIERS_MAX:
            chemin, fiche, profondeur = pile.pop()
            # Un dossier qui se contient lui-même ferait tourner sans fin.
            if fiche is None or fiche.secteur in vus or profondeur > PROFONDEUR_MAX:
                continue
            vus.add(fiche.secteur)
            for nom, renvoi, partition in self._noms(self._court(fiche, etat.vat, DOSSIER_MAX)):
                enfant = self.fiche(self.situer(partition, renvoi, etat.vat))
                if enfant is None:
                    continue
                ici = f"{chemin}/{nom}"
                etat.fichiers[ici] = enfant
                if enfant.dossier:
                    pile.append((ici, enfant, profondeur + 1))

    @staticmethod
    def _noms(d: bytes) -> Iterator[tuple[str, int, int]]:
        ou = 0
        while ou + 38 <= len(d):
            if struct.unpack_from("<H", d, ou)[0] != 257:
                return
            drapeaux, long_nom = d[ou + 18], d[ou + 19]
            _, bloc, partition = struct.unpack_from("<IIH", d, ou + 20)
            debut = ou + 38 + struct.unpack_from("<H", d, ou + 36)[0]
            nom = _texte(d[debut : debut + long_nom]).replace("/", "_").replace("\0", "")
            # 4 : effacé ; 8 : le dossier parent.
            if nom and not drapeaux & 12:
                yield nom, bloc, partition
            ou = debut + long_nom + 3 & ~3


def _ligne(chemin: str, efface: bool, f: Fiche) -> str:
    """Une ligne au format de `fls -m`. Un saut de ligne dans un nom couperait la liste."""
    chemin = re.sub(r"[\r\n\x85\u2028\u2029]", " ", chemin)
    dates = "|".join(str(x or 0) for x in (f.lu, f.modifie, f.change, f.cree))
    mode = "d/drwxrwxrwx" if f.dossier else "r/rrwxrwxrwx"
    suffixe = " (deleted)" if efface else ""
    return f"0|{chemin}{suffixe}|{PREFIXE}{f.secteur}|{mode}|0|0|{f.octets}|{dates}\n"


def lister(volume: Volume, sortie: Path) -> dict:
    """Écrit la liste des fichiers, présents puis effacés, et rend l'histoire du disque."""
    etats = volume.etats()
    utiles = [e for e in etats if e.fichiers]
    dernier = etats[-1] if etats else Etat(None, None)
    presents = {(chemin, f.dossier) for chemin, f in dernier.fichiers.items()}
    vus = {f.identite for f in dernier.fichiers.values() if not f.dossier}
    with sortie.open("w", encoding="utf-8", errors="replace", newline="\n") as s:
        for chemin, f in sorted(dernier.fichiers.items()):
            s.write(_ligne(chemin, False, f))
        for etat in reversed(etats[:-1]):
            for chemin, f in sorted(etat.fichiers.items()):
                # Un fichier renommé puis effacé n'est rendu qu'une fois, sous son dernier nom.
                cle = (chemin, True) if f.dossier else f.identite
                if cle in vus or (chemin, f.dossier) in presents and f.dossier:
                    continue
                vus.add(cle)
                s.write(_ligne(chemin, True, f))
    dates = [e.date for e in etats if e.date]
    return {
        "etats": len(etats), "etats_avec_fichiers": len(utiles),
        "premier": min(dates, default=None), "dernier": max(dates, default=None),
        "formate_le": volume.formate_le, "nom": volume.nom,
    }  # fmt: skip


def extraire(copie: Path, octet: int, entree: str, cible: BinaryIO) -> bool:
    """Le contenu du fichier dont la fiche est à ce secteur."""
    with ouvrir(copie, octet) as f:
        volume = Volume(f)
        fiche = volume.fiche(int(entree.removeprefix(PREFIXE)))
        if fiche is None:
            return False
        ecrits = 0
        for bloc in volume.contenu(fiche):
            ecrits += len(bloc)
            cible.write(bloc)
        return ecrits == fiche.octets


if __name__ == "__main__":
    # Remplace icat pour un volume UDF : python -m moteur_sleuthkit.udf IMAGE OCTET ENTREE
    copie, octet, entree = sys.argv[1:]
    sys.exit(0 if extraire(Path(copie), int(octet), entree, sys.stdout.buffer) else 1)
