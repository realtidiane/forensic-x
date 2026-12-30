"""Fabrique de petites ruches du registre de Windows, assez justes pour libregf.

Lancé seul, écrit dans DOSSIER celles du poste fictif : python3 ruches.py DOSSIER"""

import codecs
import struct
import sys
from functools import reduce
from operator import xor
from pathlib import Path

ENTETE, SECTEUR = 4096, 512
SZ, BINAIRE, DWORD, MULTI = 1, 3, 4, 7


def texte(valeur: str) -> bytes:
    return (valeur + "\0").encode("utf-16-le")


def filetime(secondes: int) -> bytes:
    return struct.pack("<Q", (secondes + 11_644_473_600) * 10**7)


class Cellules:
    def __init__(self) -> None:
        # Les 32 premiers octets sont l'en-tête du bloc « hbin ».
        self.octets = bytearray(32)

    def ajouter(self, contenu: bytes) -> int:
        place, taille = len(self.octets), (len(contenu) + 4 + 7) // 8 * 8
        self.octets += struct.pack("<i", -taille) + contenu.ljust(taille - 4, b"\0")
        return place


def _cle(c: Cellules, nom: str, contenu: dict, date: int, racine: bool) -> int:
    """`contenu` : un dictionnaire est une clé, un couple (type, octets) une valeur.

    « nom= » est la valeur « nom », pour une clé qui a aussi une fille de ce nom."""
    filles = {n: v for n, v in contenu.items() if isinstance(v, dict)}
    valeurs = {n: v for n, v in contenu.items() if not isinstance(v, dict)}
    # libregf cherche une clé par son nom dans une liste triée.
    places = [_cle(c, n, filles[n], date, False) for n in sorted(filles, key=str.upper)]
    liste = 0xFFFFFFFF
    if places:
        liste = c.ajouter(b"li" + struct.pack(f"<H{len(places)}I", len(places), *places))
    champs = []
    for n, (genre, octets) in valeurs.items():
        if len(octets) <= 4:
            taille, place = len(octets) | 0x80000000, int.from_bytes(octets, "little")
        else:
            taille, place = len(octets), c.ajouter(octets)
        lettres = n.removesuffix("=").encode("latin-1")
        entete = struct.pack("<HIIIHH", len(lettres), taille, place, genre, 1, 0)
        champs.append(c.ajouter(b"vk" + entete + lettres))
    suite = c.ajouter(struct.pack(f"<{len(champs)}I", *champs)) if champs else 0xFFFFFFFF
    lettres = nom.encode("latin-1")
    return c.ajouter(
        b"nk" + struct.pack("<H", 0x2C if racine else 0x20) + filetime(date)
        + struct.pack(
            "<15I", 0, 0, len(places), 0, liste, 0xFFFFFFFF, len(champs), suite, 0xFFFFFFFF,
            0xFFFFFFFF, 0, 0, 0, 0, 0,
        )
        + struct.pack("<HH", len(lettres), 0) + lettres
    )  # fmt: skip


def ruche(contenu: dict, date: int = 1_707_250_000, numeros: tuple[int, int] = (7, 7)) -> bytes:
    c = Cellules()
    racine = _cle(c, "ROOT", contenu, date, True)
    reste = -len(c.octets) % ENTETE
    if 0 < reste < 8:
        reste += ENTETE
    if reste:
        c.octets += struct.pack("<i", reste) + bytes(reste - 4)
    c.octets[:32] = b"hbin" + struct.pack("<2I", 0, len(c.octets)) + bytes(20)
    entete = bytearray(ENTETE)
    struct.pack_into("<4s2IQ6I", entete, 0, b"regf", *numeros, 0, 1, 5, 0, 1, racine, len(c.octets))
    struct.pack_into("<I", entete, 44, 1)
    struct.pack_into("<I", entete, 508, reduce(xor, struct.unpack_from("<127I", entete)))
    return bytes(entete + c.octets)


def journal(ruche: bytes, numero: int, pages: dict[int, bytes] | None = None) -> bytes:
    """Un journal qui réécrit des pages de la ruche, toutes si `pages` est absent."""
    from moteur_sleuthkit.registre import marvin32

    pages = pages or {0: ruche[ENTETE:]}
    corps = b"".join(struct.pack("<2I", p, len(x)) for p, x in pages.items())
    corps += b"".join(pages.values())
    corps = corps.ljust(-(-(40 + len(corps)) // SECTEUR) * SECTEUR - 40, b"\0")
    debut = b"HvLE" + struct.pack(
        "<5I", 40 + len(corps), 0, numero, len(ruche) - ENTETE, len(pages)
    ) + struct.pack("<Q", marvin32(corps))  # fmt: skip
    return ruche[:SECTEUR] + debut + struct.pack("<Q", marvin32(debut)) + corps


def arbre(chemin: str, contenu: dict) -> dict:
    for partie in reversed(chemin.split("\\")):
        contenu = {partie: contenu}
    return contenu


def unir(*arbres: dict) -> dict:
    uni = {}
    for a in arbres:
        for nom, v in a.items():
            uni[nom] = unir(uni[nom], v) if nom in uni and isinstance(v, dict) else v
    return uni


def compteur(nombre: int, date: bytes) -> tuple[int, bytes]:
    """Une valeur de UserAssist."""
    octets = struct.pack("<2I", 0, nombre).ljust(60, b"\0") + date
    return BINAIRE, octets.ljust(72, b"\0")


def compte(nom: str, connexion: bytes, desactive: bool = False) -> dict:
    """Le registre d'une machine dont le seul compte, 1001, est administrateur."""
    f = bytearray(80)
    f[8:16] = connexion
    struct.pack_into("<I", f, 48, 1001)
    struct.pack_into("<H", f, 56, desactive)
    struct.pack_into("<H", f, 66, 5)
    sid = bytes((1, 5, 0, 0, 0, 0, 0, 5)) + struct.pack("<5I", 21, 1, 2, 3, 1001)
    groupe = struct.pack("<13I", *[0] * 10, 0, len(sid), 1) + sid
    comptes = r"SAM\Domains\Account\Users"
    return unir(
        arbre(comptes + r"\000003E9", {"F": (BINAIRE, bytes(f))}),
        arbre(comptes + "\\Names\\" + nom, {"": (1001, b"")}),
        arbre(r"SAM\Domains\Builtin\Aliases\00000220", {"C": (BINAIRE, groupe)}),
    )


def poste(dossier: Path) -> None:
    date = 1_600_482_860
    copie, lance = r"C:\Users\Awa\copie.exe", filetime(date)
    courante = r"Microsoft\Windows\CurrentVersion"
    usb = r"ControlSet001\Enum\USBSTOR\Disk&Ven_Essai\0123456789&0"
    ruches = {
        "SOFTWARE": arbre(r"Microsoft\Windows NT\CurrentVersion", {
            "ProductName": (SZ, texte("Windows fictif")),
        }),
        "SYSTEM": unir(
            {"Select": {"Current": (DWORD, b"\1\0\0\0")}},
            arbre(r"ControlSet001\Services\Copie", {
                "ImagePath": (SZ, texte(copie)), "Start": (DWORD, b"\2\0\0\0"),
            }),
            # Le nom qu'écrivent aussi les journaux publics rangés sur ce disque.
            arbre(r"ControlSet001\Control\ComputerName\ComputerName", {
                "ComputerName": (SZ, texte("PC01")),
            }),
            arbre(usb, {"FriendlyName": (SZ, texte("Clé d'essai"))}),
            arbre(usb + r"\Properties\{83da6326-97a6-4088-9453-a1923f573b29}\0066", {
                "": (BINAIRE, lance),
            }),
        ),
        "SAM": compte("awa", lance),
        "NTUSER.DAT": unir(
            arbre(f"Software\\{courante}\\Run", {"Copie": (SZ, texte(copie))}),
            arbre(f"Software\\{courante}\\Explorer\\UserAssist\\{{X}}\\Count", {
                codecs.encode(copie, "rot13"): compteur(3, lance),
            }),
            arbre(f"Software\\{courante}\\Explorer\\TypedPaths", {
                "url1": (SZ, texte(r"\\10.0.0.5\c$")),
            }),
        ),
    }  # fmt: skip
    for nom, contenu in ruches.items():
        (dossier / nom).write_bytes(ruche(contenu, date))


if __name__ == "__main__":
    poste(Path(sys.argv[1]))
