"""Un petit disque UDF gravé en deux fois, écrit octet par octet d'après ECMA-167."""

import io
import struct

import pytest

from moteur_sleuthkit import udf

S, DEBUT, VIDE = 2048, 300, 0xFFFFFFFF
JOUR = struct.pack("<HhBBBBBBBB", 0x1000, 2015, 3, 24, 12, 0, 0, 0, 0, 0)


def etiqueter(genre: int, corps: bytes) -> bytes:
    """`corps` : le secteur entier, dont les 16 premiers octets sont remplacés."""
    tete = bytearray(struct.pack("<HHBBHHHI", genre, 3, 0, 0, 0, 0, 0, 0))
    tete[4] = sum(tete) & 255
    return (bytes(tete) + corps[16:]).ljust(S, b"\0")


def fiche(genre: int, contenu: bytes, morceaux: bytes = b"", octets: int | None = None) -> bytes:
    zone = morceaux or contenu
    b = bytearray(176)
    b[27], b[34] = genre, 0 if morceaux else 3
    struct.pack_into("<Q", b, 56, len(contenu) if octets is None else octets)
    for place in (72, 84, 96):
        b[place : place + 12] = JOUR
    struct.pack_into("<I", b, 172, len(zone))
    return etiqueter(261, bytes(b) + zone)


def nom(texte: str, bloc: int, dossier: bool = False) -> bytes:
    lettres = b"\x10" + texte.encode("utf-16-be")
    b = bytearray(38)
    struct.pack_into("<H", b, 0, 257)
    b[18], b[19] = 2 * dossier, len(lettres)
    struct.pack_into("<IIH", b, 20, S, bloc, 1)
    b += lettres
    return bytes(b.ljust(len(b) + 3 & ~3, b"\0"))


@pytest.fixture
def disque():
    """Première gravure : « plan été.docx » et « gardé.txt ». La seconde ne garde que ce dernier."""
    secteurs = {}
    physique = struct.pack("<BBHH", 1, 6, 1, 0)
    virtuelle = bytearray(64)
    virtuelle[0:2] = b"\x02\x40"
    virtuelle[5:28] = udf.NOM_VIRTUEL.ljust(23, b"\0")
    lvd = bytearray(440) + physique + virtuelle
    struct.pack_into("<IIH", lvd, 248, S, 0, 1)
    struct.pack_into("<I", lvd, 268, 2)
    pd = bytearray(196)
    struct.pack_into("<II", pd, 188, DEBUT, 1000)
    ancre = bytearray(32)
    struct.pack_into("<II", ancre, 16, 4 * S, 257)
    fsd = bytearray(416)
    struct.pack_into("<IIH", fsd, 400, S, 1, 1)
    secteurs |= {
        256: etiqueter(2, bytes(ancre)), 257: etiqueter(5, bytes(pd)),
        258: etiqueter(6, bytes(lvd)), 259: etiqueter(8, bytes(16)),
        DEBUT: etiqueter(256, bytes(fsd)),
        DEBUT + 1: fiche(4, nom("plan été.docx", 2) + nom("gardé.txt", 3)),
        # Le contenu est dans le bloc 10 de la partition, hors de la fiche.
        DEBUT + 2: fiche(5, b"", struct.pack("<II", 6, 10), 6),
        DEBUT + 3: fiche(5, b"court"),
        DEBUT + 10: b"secret",
        DEBUT + 11: fiche(248, struct.pack("<4I", 0, 1, 2, 3) + bytes(36)),
        # La racine réécrite plus loin : la table virtuelle la suit.
        DEBUT + 12: fiche(4, nom("gardé.txt", 3)),
        DEBUT + 13: fiche(248, struct.pack("<4I", 0, 12, VIDE, 3) + bytes(36)),
    }  # fmt: skip
    image = bytearray((DEBUT + 14) * S)
    for n, b in secteurs.items():
        image[n * S : n * S + len(b)] = b
    return bytes(image)


def test_fichier_efface_d_un_disque_grave(disque, tmp_path):
    volume = udf.Volume(io.BytesIO(disque))
    histoire = udf.lister(volume, tmp_path / "liste")
    assert (histoire["etats"], histoire["etats_avec_fichiers"]) == (2, 2)
    garde, efface = (tmp_path / "liste").read_text().splitlines()
    assert garde.startswith(f"0|/gardé.txt|udf-{DEBUT + 3}|r/") and "|5|1427198400|" in garde
    assert efface.startswith(f"0|/plan été.docx (deleted)|udf-{DEBUT + 2}|r/")
    (tmp_path / "copie").write_bytes(disque)
    cible = io.BytesIO()
    assert udf.extraire(tmp_path / "copie", 0, f"udf-{DEBUT + 2}", cible)
    assert cible.getvalue() == b"secret"


def test_dossier_qui_se_contient(disque, tmp_path):
    piege = bytearray(disque)
    piege[(DEBUT + 12) * S : (DEBUT + 13) * S] = fiche(4, nom("boucle", 1, dossier=True))
    udf.lister(udf.Volume(io.BytesIO(bytes(piege))), tmp_path / "liste")
    assert "boucle/boucle" not in (tmp_path / "liste").read_text()


@pytest.mark.parametrize("fin", [0, 300 * S, (DEBUT + 5) * S])
def test_disque_coupe(disque, tmp_path, fin):
    try:
        udf.lister(udf.Volume(io.BytesIO(disque[:fin])), tmp_path / "liste")
    except udf.PasUdf:
        assert fin == 0
