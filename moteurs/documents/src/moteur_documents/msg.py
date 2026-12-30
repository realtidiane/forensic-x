"""Fichiers .msg d'Outlook : un fichier composé où chaque propriété est un flux."""

import io
import struct
from collections.abc import Iterator
from pathlib import Path

import olefile

from .courriels import CORPS, CORPS_RTF, PAGE, destinataire, filetime, outlook
from .lu import Illisible, Sortie
from .texte import decoder

FLUX_MAX = 256 * 1024**2


def _lire(o: olefile.OleFileIO, chemin: list[str]) -> bytes | None:
    if not o.exists(chemin):
        return None
    if o.get_size(chemin) > FLUX_MAX:
        raise Illisible("flux de plus de 256 Mo")
    return o.openstream(chemin).read()


def _proprietes(o: olefile.OleFileIO, base: list[str], entete: int) -> dict:
    """Les textes de `base`, puis les nombres et les dates de son flux de propriétés."""
    p: dict = {}
    for chemin in o.listdir(streams=True, storages=False):
        if chemin[:-1] != base or not chemin[-1].startswith("__substg1.0_"):
            continue
        code = chemin[-1][12:20]
        try:
            numero, type_ = int(code[:4], 16), int(code[4:], 16)
        except ValueError:
            continue
        if type_ in (0x001F, 0x001E, 0x0102) and len(chemin[-1]) == 20:
            brut = _lire(o, chemin) or b""
            p[numero] = (
                brut.decode("utf-16-le", "replace") if type_ == 0x001F
                else decoder(brut) if type_ == 0x001E else brut
            )  # fmt: skip
    fixes = (_lire(o, [*base, "__properties_version1.0"]) or b"")[entete:]
    for debut in range(0, len(fixes) - 15, 16):
        type_, numero, _, valeur = struct.unpack_from("<HHI8s", fixes, debut)
        if type_ == 0x0040:
            p[numero] = filetime(int.from_bytes(valeur, "little"))
        elif type_ == 0x0003:
            p[numero] = int.from_bytes(valeur[:4], "little")
    return p


def _decompresser(brut: bytes) -> bytes:
    """Le corps RTF d'Outlook est compressé (MS-OXRTFCP), avec un dictionnaire connu."""
    if len(brut) < 16:
        return b""
    _, brute, signe, _ = struct.unpack_from("<IIII", brut)
    if signe == 0x414C454D:
        return brut[16:]
    if signe != 0x75465A4C:
        return b""
    dico = bytearray(
        b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern"
        b" \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier"
        b"{\\colortbl\\red0\\green0"
        b"\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx"
    )
    dico += b"\0" * (4096 - len(dico))
    ou, lu, sortie = 207, 16, bytearray()
    while lu < len(brut) and len(sortie) < min(brute, 32 * 1024**2):
        drapeaux = brut[lu]
        lu += 1
        for bit in range(8):
            if drapeaux >> bit & 1:
                if lu + 2 > len(brut):
                    return bytes(sortie)
                mot = brut[lu] << 8 | brut[lu + 1]
                lu += 2
                debut, longueur = mot >> 4, (mot & 15) + 2
                if debut == ou:
                    return bytes(sortie)
                for i in range(longueur):
                    c = dico[(debut + i) % 4096]
                    sortie.append(c)
                    dico[ou] = c
                    ou = (ou + 1) % 4096
            elif lu < len(brut):
                sortie.append(brut[lu])
                dico[ou] = brut[lu]
                ou = (ou + 1) % 4096
                lu += 1
    return bytes(sortie)


def _pieces(o: olefile.OleFileIO, base: list[str], dossiers: list[str]) -> Iterator:
    for numero, d in enumerate(dossiers, 1):
        p = _proprietes(o, [*base, d], 8)
        nom = p.get(0x3707) or p.get(0x3704) or p.get(0x3001) or f"pièce {numero}"
        contenu = p.get(0x3701)
        if isinstance(contenu, bytes):
            yield nom, io.BytesIO(contenu).read


def _un(o: olefile.OleFileIO, base: list[str], sortie: Sortie, niveau: int) -> None:
    n = len(base)
    enfants = sorted({c[n] for c in o.listdir(streams=True, storages=True)
                      if len(c) > n and c[:n] == base})  # fmt: skip
    personnes: dict[int, list[str]] = {}
    for d in enfants:
        if d.startswith("__recip_version1.0"):
            q = _proprietes(o, [*base, d], 8)
            if qui := destinataire(q.get(0x3001), q.get(0x39FE) or q.get(0x3003)):
                personnes.setdefault(q.get(0x0C15) or 1, []).append(qui)
    p = _proprietes(o, base, 24 if niveau else 32)
    page, riche = p.get(PAGE), p.get(CORPS_RTF)
    pieces = [d for d in enfants if d.startswith("__attach_version1.0")]
    outlook(
        sortie, p, (p.get(CORPS), page, _decompresser(riche) if isinstance(riche, bytes) else None),
        None, None, personnes, _pieces(o, base, pieces),
    )  # fmt: skip
    # Un courriel joint à un autre est rangé dans un dossier, pas dans un flux.
    for d in pieces:
        dedans = [*base, d, "__substg1.0_3701000D"]
        if niveau < 5 and o.exists([*dedans, "__properties_version1.0"]):
            _un(o, dedans, sortie, niveau + 1)


def lire_msg(chemin: Path, sortie: Sortie) -> None:
    with olefile.OleFileIO(chemin) as o:
        _un(o, [], sortie, 0)
