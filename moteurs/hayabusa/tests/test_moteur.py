import hashlib
import json
import struct
import uuid
import zipfile

import pytest

from moteur_hayabusa import journaux, moteur
from moteur_hayabusa.echange import Dossiers, parcourir

IDENTIFIANT = str(uuid.uuid4())
FAUX = """#!/bin/sh
# Remplace Hayabusa : une alerte par ligne préparée, avec le vrai chemin du premier journal.
while [ "$1" != --directory ]; do shift; done
sed "s|JOURNAL|$2/0001/journal.evtx|" "$(dirname "$0")/reponse" > alertes.jsonl
[ ! -f "$(dirname "$0")/erreurs" ] || { mkdir logs; cp "$(dirname "$0")/erreurs" logs/e.log; }
exit "$(cat "$(dirname "$0")/code" 2>/dev/null || echo 0)"
"""


def evtx(blocs=1, annonces=None):
    entete = bytearray(4096)
    entete[:8] = b"ElfFile\0"
    struct.pack_into("<H", entete, 42, blocs if annonces is None else annonces)
    return bytes(entete) + b"\0" * 65536 * blocs


def alerte(gravite="high", regle="r1", **champs):
    return {
        "Timestamp": "2022-02-22T10:10:10.1234567Z", "RuleTitle": f"Règle {regle}",
        "Level": gravite, "Computer": "PC1", "Channel": "Security", "EventID": 4624,
        "RecordID": 7, "AllFieldInfo": {"User": "awa", "Vide": "-"}, "RuleID": regle,
        "RuleFile": "r.yml", "EvtxFile": "JOURNAL",
    } | champs  # fmt: skip


@pytest.fixture
def d(tmp_path):
    dossiers = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    for dossier in vars(dossiers).values():
        dossier.mkdir()
    return dossiers


@pytest.fixture
def outil(tmp_path):
    dossier = tmp_path / "hayabusa"
    (dossier / "rules").mkdir(parents=True)
    (dossier / "rules" / "r.yml").write_text("author: 'Awa D.'\ntitle: x\nid: r1\n")
    (dossier / "VERSION").write_text("4.5.2\n")
    (dossier / "hayabusa").write_text(FAUX)
    (dossier / "hayabusa").chmod(0o755)
    (dossier / "reponse").write_text("\n")
    return dossier


@pytest.fixture
def analyser(d, outil):
    def _analyser(contenu, nom="Security.evtx", alertes=()):
        (outil / "reponse").write_text("".join(json.dumps(a) + "\n" for a in alertes) or "\n")
        (d.copies / nom).write_bytes(contenu)
        demande = {
            "version": 1, "fichier": nom, "sha256": hashlib.sha256(contenu).hexdigest(),
        }  # fmt: skip
        (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
        parcourir(d, moteur.Hayabusa(outil).analyser)
        resultat = d.resultats / IDENTIFIANT
        assert not (resultat / "travail").exists()
        constats = resultat / "constats.jsonl"
        return (
            json.loads((resultat / "etat.json").read_text()),
            [json.loads(x) for x in constats.read_text().splitlines()] if constats.exists() else [],
        )

    return _analyser


def archive(tmp_path, *membres):
    chemin = tmp_path / "essai.zip"
    with zipfile.ZipFile(chemin, "w", zipfile.ZIP_DEFLATED) as z:
        for nom, contenu in membres:
            z.writestr(nom, contenu)
    return chemin.read_bytes()


def test_journal_seul(analyser):
    alertes = [alerte("informational"), alerte("low", "r2"), alerte("critical")]
    etat, constats = analyser(evtx(), alertes=alertes)
    assert etat["etat"] == "terminee"
    assert "1 alertes d'information" in etat["message"]
    assert [c["donnees"]["gravite"] for c in constats] == ["critical", "low"]
    premier = constats[0]
    assert premier["sources"] == [{"fichier": "bruts/alertes.jsonl", "ligne": 2}]
    assert premier["donnees"]["journal"] == "Security.evtx"
    assert premier["donnees"]["auteurs_de_la_regle"] == "Awa D."
    assert premier["donnees"]["details"] == "User : awa"


def test_archive(analyser, tmp_path):
    contenu = archive(
        tmp_path, ("../../Logs/System.EVTX", evtx()), ("lisez-moi.txt", b"x"), ("b.evtx", evtx())
    )
    etat, constats = analyser(contenu, "logs.zip", [alerte()])
    assert etat["message"].startswith("2 journaux lus.")
    assert constats[0]["donnees"]["journal"] == "../../Logs/System.EVTX"


@pytest.mark.parametrize("mauvais", [evtx(1, annonces=3), b"pas un journal", b""])
def test_journal_douteux_signale(analyser, tmp_path, mauvais):
    contenu = archive(tmp_path, ("bon.evtx", evtx()), ("coupe.evtx", mauvais))
    etat, _ = analyser(contenu, "logs.zip")
    assert etat["etat"] == "partielle" and "coupe.evtx" in etat["message"]
    assert "bon.evtx" not in etat["message"]


def test_erreur_d_hayabusa_signalee(analyser, outil):
    (outil / "erreurs").write_text("[ERROR]\nEventFile: /x/travail/0001/journal.evtx\nError: y\n")
    etat, _ = analyser(evtx())
    assert etat["etat"] == "partielle" and "Security.evtx" in etat["message"]


def test_arret_d_hayabusa(analyser, outil):
    (outil / "code").write_text("1")
    assert analyser(evtx())[0]["etat"] == "echouee"


def test_fichier_refuse(analyser):
    etat, _ = analyser(b"n'importe quoi", "note.txt")
    assert etat["etat"] == "echouee" and ".evtx" in etat["message"]


def test_archive_sans_journal(analyser, tmp_path):
    etat, _ = analyser(archive(tmp_path, ("a.txt", b"x")), "a.zip")
    assert "aucun journal" in etat["message"]


def test_archive_qui_gonfle(analyser, tmp_path, monkeypatch):
    monkeypatch.setattr(journaux, "TAILLE_MAX", 100_000)
    etat, _ = analyser(archive(tmp_path, ("a.evtx", evtx(4))), "a.zip")
    assert "dépasse" in etat["message"]


def test_les_plus_graves_d_abord(analyser, monkeypatch):
    monkeypatch.setattr(moteur, "CONSTATS_MAX", 2)
    etat, constats = analyser(evtx(), alertes=[alerte("low"), alerte("low"), alerte("high")])
    assert [c["donnees"]["gravite"] for c in constats] == ["high", "low"]
    assert "2 alertes sur 3" in etat["message"]


def test_gravite_inconnue_gardee(analyser):
    _, constats = analyser(evtx(), alertes=[alerte("critical"), alerte("nouvelle")])
    assert [c["donnees"]["gravite"] for c in constats] == ["nouvelle", "critical"]


def test_details_tres_longs(analyser):
    _, constats = analyser(evtx(), alertes=[alerte(AllFieldInfo={"Cmd": "A" * 50_000})])
    assert len(constats[0]["donnees"]["details"]) < 2100


def test_noms_tres_longs(analyser, tmp_path):
    membres = [(f"{'x' * 3000}/{n}.evtx", b"mauvais") for n in range(9)]
    etat, _ = analyser(archive(tmp_path, *membres), "logs.zip")
    assert etat["etat"] == "partielle"
    assert "0.evtx" in etat["message"] and len(etat["message"]) < 2000


def test_une_regle_frequente_ne_cache_pas_les_rares(analyser, monkeypatch):
    monkeypatch.setattr(moteur, "CONSTATS_MAX", 10)
    echecs = [alerte("high", "echec", RecordID=n) for n in range(50)]
    rares = [alerte("low", "ajout"), alerte("medium", "tache"), alerte("medium", "tache")]
    etat, constats = analyser(evtx(), alertes=[*echecs, *rares])
    donnees = [c["donnees"] for c in constats]
    assert [d["regle"] for d in donnees] == ["Règle echec"] * 7 + ["Règle tache"] * 2 + [
        "Règle ajout"
    ]
    assert [d["enregistrement"] for d in donnees[:7]] == list(range(7))
    assert "10 alertes sur 53" in etat["message"]
    assert "d'abord : Règle echec (50 en tout)." in etat["message"]
