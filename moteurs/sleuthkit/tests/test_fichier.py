import hashlib
import json
import uuid
import zipfile

import pytest

from moteur_sleuthkit import fichier
from moteur_sleuthkit.echange import Dossiers, parcourir

IDENTIFIANT = str(uuid.uuid4())
CONTENU = b"MZ programme fictif"
PRECISIONS = {
    "chemin": "/Users/Awa/../bilan \u202egpj.exe", "entree": "30-128-1", "partition": 63,
    "octets": len(CONTENU), "efface": False,
}  # fmt: skip
OUTIL = """#!/bin/sh
[ "$1" != -V ] || { echo "The Sleuth Kit ver 4.15.0"; exit 0; }
[ ! -f "$0.sortie" ] || cat "$0.sortie"
"""


@pytest.fixture
def extraire(tmp_path):
    d = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    outils = tmp_path / "outils"
    for dossier in (*vars(d).values(), outils):
        dossier.mkdir()
    for nom in ("mmls", "icat"):
        (outils / nom).write_text(OUTIL)
        (outils / nom).chmod(0o755)
    (outils / "mmls.sortie").write_text("Units are in 4096-byte sectors\n")

    def _extraire(contenu=CONTENU, **autres):
        (outils / "icat.sortie").write_bytes(contenu)
        (d.copies / "disque.dd").write_bytes(b"x" * 1024)
        demande = {
            "version": 1, "fichier": "disque.dd",
            "sha256": hashlib.sha256(b"x" * 1024).hexdigest(), "precisions": PRECISIONS | autres,
        }  # fmt: skip
        (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
        parcourir(d, fichier.Extracteur(outils).analyser)
        resultat = d.resultats / IDENTIFIANT
        return json.loads((resultat / "etat.json").read_text()), resultat

    return _extraire


def test_un_fichier_sort_seul(extraire):
    etat, resultat = extraire()
    assert etat["etat"] == "terminee", etat
    c = json.loads((resultat / "constats.jsonl").read_text())
    d = c["donnees"]
    assert c["type"] == "fichier_extrait" and d["chemin"] == PRECISIONS["chemin"]
    assert d["sha256"] == hashlib.sha256(CONTENU).hexdigest()
    with zipfile.ZipFile(resultat / "bruts" / fichier.ARCHIVE) as z:
        assert z.namelist() == ["bilan _gpj.exe"] and z.read("bilan _gpj.exe") == CONTENU
    manifeste = json.loads((resultat / "manifeste.json").read_text())
    assert f"bruts/{fichier.ARCHIVE}" in manifeste["sha256_sorties"]
    recu = manifeste["commandes"][1]["arguments"]
    assert recu[3:7] == ["-o", "63", "-b", "4096"] and recu[-1] == "30-128-1"
    assert not (resultat / "travail").exists()


@pytest.mark.parametrize("contenu", [CONTENU[:5], CONTENU + b"suite"])
def test_un_contenu_d_une_autre_taille_est_signale(extraire, contenu):
    etat, _ = extraire(contenu)
    assert etat["etat"] == "partielle" and "en partie" in etat["message"]


def test_un_fichier_efface_est_signale(extraire):
    etat, _ = extraire(efface=True)
    assert etat["etat"] == "terminee" and "effacé" in etat["message"]


@pytest.mark.parametrize(
    ("autres", "message"),
    [
        ({"entree": "-V"}, "illisible"),
        ({"entree": "30;id"}, "illisible"),
        ({"partition": "0"}, "illisible"),
        ({"partition": -1}, "illisible"),
        ({"octets": True}, "illisible"),
        ({"octets": 0}, "vide"),
        ({"octets": 2 * 1024**3}, "gigaoctet"),
        ({"contenu": b""}, "plus lisible"),
    ],
)
def test_demande_refusee(extraire, autres, message):
    etat, resultat = extraire(**autres)
    assert etat["etat"] == "echouee" and message in etat["message"]
    assert not (resultat / "manifeste.json").exists()
