import bz2
import gzip
import io
import struct
import subprocess
import tarfile
import zipfile

import pytest

from moteur_sleuthkit import morceaux
from moteur_sleuthkit.echange import Echec

DISQUE = bytes(range(256)) * 40
DESCRIPTEUR = """# Disk DescriptorFile
version=1
CID=123a
parentCID={}
RW 20 FLAT "{}" 0
"""


def en_zip(contenus: dict[str, bytes | str]) -> bytes:
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w") as z:
        for nom, contenu in contenus.items():
            z.writestr(nom, contenu)
    return f.getvalue()


def en_tar(nom: str, contenu: bytes) -> bytes:
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w:gz") as t:
        membre = tarfile.TarInfo(nom)
        membre.size = len(contenu)
        t.addfile(membre, io.BytesIO(contenu))
    return f.getvalue()


@pytest.fixture
def preparer(tmp_path):
    def _preparer(contenu: bytes):
        (tmp_path / "copie").write_bytes(contenu)
        return morceaux.preparer(tmp_path / "copie", tmp_path / "travail")

    return _preparer


@pytest.mark.parametrize(
    "contenu",
    [
        DISQUE,
        gzip.compress(DISQUE),
        bz2.compress(DISQUE),
        en_tar("../../disque.img", DISQUE),
        en_zip({"CD.iso": DISQUE, "lisez-moi.txt": "x", "__MACOSX/._CD.iso": "x"}),
        en_zip({"d.002": DISQUE[5000:], "d.001": DISQUE[:5000], "d.001.txt": "rapport"}),
    ],
)
def test_image_brute_retrouvee(preparer, contenu):
    assert preparer(contenu).read_bytes() == DISQUE


@pytest.mark.parametrize(
    ("contenu", "message"),
    [
        (b"EVF2\r\n\x81\0" + DISQUE, "Ex01"),
        (b"LVF\t\r\n\xff\0" + DISQUE, "L01"),
        (b"ADSEGMENTEDFILE\0" + DISQUE, "AD1"),
        (b"AFF10\r\n\0" + DISQUE, "AFF"),
        (en_zip({"d.001": "a", "d.003": "c"}), ".002"),
        (en_zip({"a.iso": "a", "b.vhd": "b"}), "plusieurs images"),
        (gzip.compress(DISQUE)[:-20], "abîmée"),
        # Un descripteur seul, ou qui désigne un fichier absent de l'archive.
        (DESCRIPTEUR.format("ffffffff", "/copies/autre").encode(), "ne fait que décrire"),
        (en_zip({"d.vmdk": DESCRIPTEUR.format("ffffffff", "/copies/autre.vmdk"), "e.vmdk": "e"}),
         "Il manque un fichier du disque virtuel : autre.vmdk"),
        # Des instantanés : VMDK, QCOW2, VHD, VDI.
        (DESCRIPTEUR.format("12345678", "x").encode(), "instantané"),
        (struct.pack(">4sIQ", b"QFI\xfb", 3, 104) + bytes(1000), "instantané"),
        (b"conectix" + bytes(52) + struct.pack(">I", 4) + bytes(1000), "instantané"),
        (bytes(64) + b"\x7f\x10\xda\xbe" + bytes(8) + struct.pack("<I", 4) + bytes(1000),
         "instantané"),
    ],
)  # fmt: skip
def test_image_refusee(preparer, contenu, message):
    with pytest.raises(Echec, match=message):
        preparer(contenu)


def en_7z(contenu: bytes) -> bytes:
    """bsdtar écrit un vrai 7z depuis une archive .tar."""
    return subprocess.run(
        ["bsdtar", "--format", "7zip", "-cf", "-", "@-"],
        input=en_tar("a b/d 1.dd", contenu), capture_output=True, check=True,
    ).stdout  # fmt: skip


@pytest.mark.parametrize("archive", [
    lambda c: en_zip({"d.dd": c}), lambda c: en_tar("d.dd", c),
    pytest.param(en_7z, marks=pytest.mark.skipif(
        not morceaux.BSDTAR.exists(), reason="bsdtar est absent de cette machine")),
])  # fmt: skip
def test_place_insuffisante(preparer, monkeypatch, tmp_path, archive):
    """Le refus vient avant la première écriture, avec les nombres."""
    monkeypatch.setattr(morceaux, "RESERVE", 1 << 60)
    with pytest.raises(
        Echec, match=r"pas assez de place.* : il faut \d+,\d Go libres, il en reste"
    ):
        preparer(archive(DISQUE))
    assert not list((tmp_path / "travail").iterdir())


def test_place_insuffisante_malgre_la_taille_annoncee(preparer, monkeypatch):
    """Un fichier .gz ne dit pas sa taille : seuls les octets écrits comptent."""
    monkeypatch.setattr(morceaux, "RESERVE", 1 << 60)
    with pytest.raises(Echec, match=r"pour ouvrir l'image\. Libérez"):
        preparer(gzip.compress(DISQUE))


def test_disque_virtuel_converti(preparer, tmp_path, monkeypatch):
    """Le format est donné à qemu-img, et le descripteur ne désigne que des fichiers sortis ici."""
    faux = tmp_path / "qemu-img"
    faux.write_text('#!/bin/sh\necho "$@" >"$(dirname "$0")/appel"\ncat "$6" >"$7"\n')
    faux.chmod(0o755)
    monkeypatch.setattr(morceaux, "QEMU", faux)
    texte = DESCRIPTEUR.format("ffffffff", "PC-flat.vmdk")
    lu = preparer(en_zip({"vm/PC.vmdk": texte, "vm/PC-flat.vmdk": DISQUE})).read_text()
    assert '"partie-1.vmdk"' in lu and "PC-flat" not in lu
    assert (tmp_path / "appel").read_text().startswith("convert -f vmdk -O raw ")
