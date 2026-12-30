"""Courriels effacés d'une boîte Outlook : cherche leurs blocs un par un, sans passer par l'index.

Un courriel effacé disparaît de l'index, mais ses blocs restent jusqu'à ce que leur place serve.
Le bloc principal d'un message commence par une signature et contient ses propriétés (MS-PST,
« Property Context »). Outlook 2013 et les suivants compressent ces blocs."""

import ctypes
import mmap
import re
import struct
import zlib
from collections.abc import Iterator
from datetime import datetime

from .courriels import CLASSE, CORPS, PAGE, SUJET, filetime
from .texte import decoder

BLOC_MAX = 65_536
# Le début du texte, qu'Outlook 2013 et les suivants gardent dans le bloc principal.
APERCU = 0x6619
# Ce qu'une personne a écrit ou reçu, pas les réglages qu'Outlook range au même endroit.
ECRITS = re.compile(
    r"ipm\.(note|schedule|appointment|contact|stickynote|task|post)\b|report\.", re.I
)
SIGNATURE = b"\xec\xbc"


def _table(c: ctypes.CDLL) -> bytes | None:
    """La substitution d'octets dont Outlook brouille ses fichiers, demandée à libpff."""
    table = ctypes.create_string_buffer(bytes(range(256)), 256)
    fait = c.libpff_encryption_decrypt(ctypes.c_uint8(1), ctypes.c_uint32(0), table,
                                       ctypes.c_size_t(256), None)  # fmt: skip
    return table.raw if fait == 1 or table.raw != bytes(range(256)) else None


def _blocs(m: mmap.mmap, table: bytes | None) -> Iterator[tuple[bytes, bool]]:
    motifs = [(SIGNATURE, None)]
    if table:
        motifs.append((bytes(table.index(x) for x in SIGNATURE), table))
    for motif, decode in motifs:
        for trouve in re.finditer(re.escape(motif), m):
            debut = trouve.start() - 2
            if debut >= 0 and debut % 64 == 0:
                bloc = m[debut : debut + BLOC_MAX]
                yield bloc.translate(decode) if decode else bloc, False
    for trouve in re.finditer(rb"\x78[\x01\x5e\x9c\xda]", m):
        if trouve.start() % 64 == 0:
            try:
                bloc = zlib.decompressobj().decompress(
                    m[trouve.start() : trouve.start() + BLOC_MAX], BLOC_MAX * 2
                )
            except zlib.error:
                continue
            if bloc[2:4] == SIGNATURE:
                yield bloc, True


def _proprietes(bloc: bytes, grand: bool) -> dict:
    """Les propriétés d'un message rangées dans son premier bloc. Les autres sont perdues."""
    carte = struct.unpack_from("<H", bloc)[0]
    nombre = struct.unpack_from("<H", bloc, carte)[0]
    if not 0 < nombre < 4000:
        raise ValueError
    bornes = struct.unpack_from(f"<{nombre + 1}H", bloc, carte + 4)

    def tas(hid: int) -> bytes:
        rang, autre = (hid >> 5 & 0x3FFF, hid >> 19) if grand else (hid >> 5 & 0x7FF, hid >> 16)
        if hid & 31 or autre or not 0 < rang <= nombre:
            raise KeyError
        return bloc[bornes[rang - 1] : bornes[rang]]

    racine = tas(struct.unpack_from("<I", bloc, 4)[0])
    genre, cle, taille, niveaux, feuilles = struct.unpack_from("<BBBBI", racine)
    if (genre, cle, taille, niveaux) != (0xB5, 2, 6, 0):
        raise ValueError
    p: dict = {}
    table = tas(feuilles)
    for ou in range(0, len(table) - 7, 8):
        numero, type_, valeur = struct.unpack_from("<HHI", table, ou)
        try:
            if type_ == 0x1F:
                p[numero] = tas(valeur).decode("utf-16-le", "replace").rstrip("\0")
            elif type_ == 0x1E:
                p[numero] = decoder(tas(valeur)).rstrip("\0")
            elif type_ == 0x40:
                p[numero] = filetime(int.from_bytes(tas(valeur)[:8], "little"))
            elif type_ == 0x03:
                p[numero] = valeur
            elif type_ == 0x102 and numero == PAGE:
                p[numero] = tas(valeur)
        except KeyError:
            continue
    # Le sujet commence parfois par deux caractères qui donnent la longueur de son préfixe.
    if p.get(SUJET, "").startswith("\x01"):
        p[SUJET] = p[SUJET][2:]
    return p


def chercher(m: mmap.mmap, c: ctypes.CDLL, connus: set) -> Iterator[dict]:
    """Les propriétés de chaque message absent de `connus`, une seule fois."""
    for bloc, grand in _blocs(m, _table(c)):
        try:
            p = _proprietes(bloc, grand)
        except (struct.error, ValueError, KeyError, IndexError):
            continue
        if not ECRITS.match(str(p.get(CLASSE) or "")):
            continue
        p[CORPS] = p.get(CORPS) or p.get(APERCU)
        if not (p.get(SUJET) or p[CORPS] or p.get(PAGE)):
            continue
        cle = empreinte(p.get(SUJET), p.get(0x0039), p.get(0x0E06))
        if cle not in connus:
            connus.add(cle)
            yield p


def empreinte(sujet: str | None, envoye: datetime | None, recu: datetime | None) -> tuple:
    quand = envoye or recu
    return (sujet or "").strip(), quand.replace(microsecond=0, tzinfo=None) if quand else None
