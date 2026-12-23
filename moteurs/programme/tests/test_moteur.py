import io
import json
import struct
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path

import pytest

from moteur_programme import moteur, regles
from moteur_programme.echange import Dossiers, empreinte, parcourir
from moteur_programme.examen import chercher_textes, entropie, examiner, lire_pe, reconnaitre

IDENTIFIANT = str(uuid.uuid4())
REGLE = """rule essai { meta: author = "Awa" description = "Mot d'essai" score = 80
 strings: $a = "motdessai" condition: $a }"""
CAPA = {
    "rules": {
        "create process": {"meta": {
            "namespace": "host-interaction/process", "lib": False, "mbc": [],
            "attack": []}, "matches": [[{"type": "absolute", "value": 4198400}, {}]]},
        "persist via Run key": {"meta": {
            "namespace": "persistence/registry", "lib": False,
            "mbc": [{"id": "F0012", "behavior": "Registry Run Keys"}],
            "attack": [{"id": "T1547.001", "technique": "Boot or Logon Autostart Execution",
                        "subtechnique": "Registry Run Keys"}]},
            "matches": [[{"type": "no address"}, {}]]},
        "contain loop": {"meta": {"lib": True}, "matches": []},
        "(internal) packer file limitation": {
            "meta": {"namespace": "internal/limitation/file", "lib": False}, "matches": []},
    }
}  # fmt: skip
FLOSS = {
    "strings": {
        "decoded_strings": [{"string": "https://exemple.test/c2", "decoded_at": 16}] * 2,
        "stack_strings": [{"string": "cmd.exe", "program_counter": 32}],
        "tight_strings": [],
    }
}


def programme(code=b"\x90" * 512, dll=False):
    """Un programme Windows minuscule, qui ne fait rien."""
    entete = b"MZ" + bytes(58) + struct.pack("<I", 64)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 1_600_000_000, 0, 0, 240, 0x2022 if dll else 0x22)
    options = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, len(code), 0, 0, 4096,
        4096, 0x140000000, 4096, 512, 6, 0, 0, 0, 6, 0, 0, 8192, 512, 0, 3, 0, 1 << 20, 4096,
        1 << 20, 4096, 0, 16) + bytes(128)  # fmt: skip
    section = struct.pack("<8sIIIIIIHHI", b".text", len(code), 4096, len(code), 512, 0, 0, 0, 0,
                          0x60000020)  # fmt: skip
    return (entete + b"PE\0\0" + coff + options + section).ljust(512, b"\0") + code


@pytest.fixture(scope="module")
def dossier_regles(tmp_path_factory):
    dossier = tmp_path_factory.mktemp("regles")
    (dossier / "regles.yar").write_text(REGLE)
    regles.compiler(dossier / "regles.yar", dossier / "regles.yarc")
    return dossier


@pytest.fixture
def outils(tmp_path):
    """Remplace capa et FLOSS."""
    dossier = tmp_path / "outils"
    dossier.mkdir()

    def ecrire(nom, sortie, code=0):
        (dossier / f"{nom}.sortie").write_text(json.dumps(sortie))
        (dossier / nom).write_text(f'#!/bin/sh\ncat "$0.sortie"\nexit {code}\n')
        (dossier / nom).chmod(0o755)

    ecrire("capa", CAPA)
    ecrire("floss", FLOSS)
    ecrire.dossier = dossier
    return ecrire


@pytest.fixture
def analyser(tmp_path, outils, dossier_regles):
    d = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    for dossier in vars(d).values():
        dossier.mkdir()

    def _analyser(contenu, nom="suspect.exe"):
        copie = d.copies / nom
        copie.write_bytes(contenu)
        demande = {"version": 1, "fichier": nom, "sha256": empreinte(copie)}
        (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
        parcourir(d, moteur.Programmes(dossier_regles, outils.dossier).analyser)
        resultat = d.resultats / IDENTIFIANT
        constats = resultat / "constats.jsonl"
        lus = [json.loads(x) for x in constats.open()] if constats.exists() else []
        assert not (resultat / "travail").exists()
        return json.loads((resultat / "etat.json").read_text()), lus

    return _analyser


def de(constats, type_):
    return [c["donnees"] for c in constats if c["type"] == type_]


def zipper(fichiers):
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w", zipfile.ZIP_DEFLATED) as z:
        for nom, contenu in fichiers.items():
            z.writestr(nom, contenu)
    return tampon.getvalue()


def test_programme(analyser):
    etat, constats = analyser(programme(b"motdessai version 1.2.3.4 http://10.0.0.9/x ".ljust(512)))
    # capa a prévenu que son étude est incomplète : l'analyste doit le savoir.
    assert etat["etat"] == "partielle" and "incomplète (programme compressé)" in etat["message"]
    (fiche,) = de(constats, "programme_examine")
    assert (fiche["genre"], fiche["architecture"]) == ("programme Windows", "x86, 64 bits")
    assert fiche["date_annoncee"] == "2020-09-13T12:26:40+00:00"
    assert (fiche["regles"], fiche["capacites"], fiche["signature"]) == (1, 2, "absente")
    (regle,) = de(constats, "regle_yara")
    assert (regle["regle"], regle["auteur"], regle["endroits"]) == ("essai", "Awa", "0x200")
    premiere, seconde = de(constats, "capacite")
    assert premiere["nom"] == "persist via Run key" and premiere["endroits"] is None
    assert premiere["techniques"].endswith("Autostart Execution : Registry Run Keys")
    assert seconde["endroits"] == "0x401000"
    textes = [(t["nature"], t["texte"]) for t in de(constats, "texte_programme")]
    assert textes == [
        ("déchiffré par le programme", "https://exemple.test/c2"),
        ("construit en mémoire", "cmd.exe"), ("adresse web", "http://10.0.0.9/x"),
        ("adresse IP", "10.0.0.9"),
    ]  # fmt: skip


def test_archive_de_plusieurs_fichiers(analyser):
    archive = zipper({"../../a.exe": programme(), "b.txt": b"motdessai", "vide": b""})
    _, constats = analyser(archive, "lot.zip")
    fiches = de(constats, "programme_examine")
    assert [(f["fichier"], f["genre"]) for f in fiches] == [
        ("../../a.exe", "programme Windows"), ("b.txt", "texte"), ("vide", "inconnu"),
    ]  # fmt: skip
    assert [r["fichier"] for r in de(constats, "regle_yara")] == ["b.txt"]


def test_document_office_examine_tel_quel(analyser):
    document = zipper({"[Content_Types].xml": "<x/>", "word/document.xml": "<y/>"})
    etat, constats = analyser(document, "lettre.docx")
    assert etat["etat"] == "terminee"
    assert [f["genre"] for f in de(constats, "programme_examine")] == ["archive ou document Office"]


def test_programme_qui_finit_par_une_archive(analyser):
    _, constats = analyser(programme() + zipper({"a": b"a"}))
    assert [f["genre"] for f in de(constats, "programme_examine")] == ["programme Windows"]


def test_archive_trop_grosse(analyser, monkeypatch):
    monkeypatch.setattr(moteur, "OCTETS_MAX", 1000)
    etat, constats = analyser(zipper({"bombe": bytes(10**6), "b": b"b"}), "lot.zip")
    assert etat["etat"] == "partielle" and "non examinés : 1 (bombe)" in etat["message"]
    assert len(de(constats, "programme_examine")) == 1


@pytest.mark.parametrize(
    ("contenu", "message"),
    [(zipper({}), "vide"), (zipper({"a": b"a" * 99})[:-10] + bytes(10), None)],
)
def test_archive_abimee(analyser, contenu, message):
    etat, _ = analyser(contenu, "lot.zip")
    assert etat["etat"] in ("echouee", "terminee")
    assert message is None or message in etat["message"]


def test_outil_en_echec(analyser, outils):
    outils("capa", {}, 14)
    outils("floss", {}, 124)
    etat, constats = analyser(programme(b"motdessai".ljust(512)))
    assert etat["etat"] == "partielle"
    assert "capa n'a pas pu étudier le code." in etat["message"]
    assert "textes cachés, faute de temps." in etat["message"]
    # Le reste de l'examen est gardé.
    assert len(de(constats, "regle_yara")) == 1


@pytest.mark.parametrize("coupe", [64, 100, 200, 400, 600])
def test_programme_abime(dossier_regles, coupe):
    fiche = examiner(programme()[:coupe], dossier_regles / "regles.yarc")
    assert fiche["fiche"]["octets"] == coupe


def test_code_compresse_ou_chiffre_signale():
    hasard = b"".join(uuid.uuid4().bytes for _ in range(512))
    assert entropie(hasard) > 7.2
    assert lire_pe(programme(hasard))["compresse"] == ".text"
    # Une place pour du code, vide dans le fichier : il se décompresse au lancement.
    vide = programme().replace(
        struct.pack("<III", 512, 4096, 512), struct.pack("<III", 8192, 4096, 0)
    )
    assert lire_pe(vide)["compresse"] == ".text" and lire_pe(programme())["compresse"] is None
    assert lire_pe(programme(dll=True))["genre"] == "bibliothèque Windows"


@pytest.mark.parametrize(
    ("debut", "forme"),
    [(b"MZ", "PE"), (b"%PDF-1.7", "PDF"), (b"bonjour", "texte"), (b"\0\1\2", "inconnu"),
     (b"", "inconnu")],
)  # fmt: skip
def test_formes(debut, forme):
    assert reconnaitre(debut) == forme


def test_textes_utiles():
    contenu = (
        b"\0http://www.w3.org/2001/x\0https://microsoft.com.pirate.test/a\0"
        + "HKCU\\Software\\Run\\x".encode("utf-16-le")
        + b"\0\0C:\\Users\\Public\\a.exe\0999.1.2.3\0bonjour tout le monde\0"
    )
    lus = [(t["nature"], t["texte"]) for t in chercher_textes(contenu)]
    assert lus == [
        ("adresse web", "https://microsoft.com.pirate.test/a"),
        ("chemin", "C:\\Users\\Public\\a.exe"), ("clé de registre", "HKCU\\Software\\Run\\x"),
    ]  # fmt: skip


@pytest.mark.parametrize(
    "piege", [b"a" * 10**6, b"http://" * 10**5, b"1." * 10**6, b"a@" * 10**6, b"C:\\" * 10**5,
              b"cmd /c" * 10**5]
)  # fmt: skip
def test_contenu_hostile_lu_vite(piege):
    debut = time.monotonic()
    chercher_textes(piege)
    assert time.monotonic() - debut < 5


def test_examen_lance_a_part(tmp_path, dossier_regles):
    (tmp_path / "a").write_bytes(b"motdessai")
    commande = [sys.executable, "-m", "moteur_programme.examen", tmp_path / "a",
                Path(dossier_regles) / "regles.yarc"]  # fmt: skip
    sortie = subprocess.run(commande, capture_output=True, check=True).stdout  # noqa: S603
    assert json.loads(sortie)["regles"][0]["regle"] == "essai"


def test_la_ponctuation_ne_fait_pas_partie_d_une_adresse():
    textes = chercher_textes(
        b'echo "http://a.test/x\\"; voir (http://b.test/y). http://c.test/z_(1)'
    )
    adresses = [t["texte"] for t in textes if t["nature"] == "adresse web"]
    assert adresses == ["http://a.test/x", "http://b.test/y", "http://c.test/z_(1)"]
