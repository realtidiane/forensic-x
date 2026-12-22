import hashlib
import json
import sys
import uuid

import pytest

from moteur_plaso import echange, psort
from moteur_plaso.echange import Dossiers, parcourir
from moteur_plaso.moteur import Plaso

IDENTIFIANT = str(uuid.uuid4())
FAUX = {
    "log2timeline": 'echo x > chronologie.plaso; exit "$(cat "$ici/code")"',
    "pinfo": 'cat "$ici/compteurs"',
    "python": 'cp "$ici/reponse" chronologie.jsonl',
}


def evenement(secondes=1_000_000_000, type_date="Creation Time", numero=7, **champs):
    return {
        "date_time": {"timestamp": 1}, "timestamp": round(secondes * 1_000_000),
        "timestamp_desc": type_date, "record_number": numero, "offset": 4096,
        "event_identifier": 7036, "hostname": "PC1", "source_name": "Service",
        "pathspec": {"type_indicator": "ZIP", "location": "/Logs/System.evtx"},
        "message": r"[7036] Hostname: PC1 Message string: Le service démarre.\r\n\r\nSuite",
        "strings": ["Spouleur", "", "démarre"],
    } | champs  # fmt: skip


@pytest.fixture
def analyser(tmp_path):
    outils = tmp_path / "outils"
    outils.mkdir()
    for nom, action in FAUX.items():
        (outils / nom).write_text(f'#!/bin/sh\nici="$(dirname "$0")"\n{action}\n')
        (outils / nom).chmod(0o755)
    d = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    for dossier in vars(d).values():
        dossier.mkdir()

    def _analyser(*evenements, illisibles=0, code=0, limite=100):
        (outils / "code").write_text(str(code))
        (outils / "reponse").write_text("".join(json.dumps(e) + "\n" for e in evenements))
        compteurs = {"parsers": {"total": len(evenements)} if evenements else {}}
        if illisibles:
            compteurs["warnings_by_parser"] = {"winevtx": illisibles}
        (outils / "compteurs").write_text(json.dumps({"storage_counters": compteurs}))
        (d.copies / "logs.zip").write_bytes(b"x")
        demande = {
            "version": 1, "fichier": "logs.zip", "sha256": hashlib.sha256(b"x").hexdigest(),
        }  # fmt: skip
        (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
        parcourir(d, Plaso(outils, limite).analyser)
        resultat = d.resultats / IDENTIFIANT
        constats = resultat / "constats.jsonl"
        return (
            json.loads((resultat / "etat.json").read_text()),
            [json.loads(x) for x in constats.read_text().splitlines()] if constats.exists() else [],
        )

    return _analyser


def test_evenement(analyser):
    etat, constats = analyser(evenement(1_000_000_000.123456))
    assert etat["etat"] == "terminee"
    assert constats == [{
        "type": "evenement", "date": "2001-09-09T01:46:40.123456+00:00", "type_date": "creation",
        "sources": [{"fichier": "bruts/chronologie.jsonl", "ligne": 0}],
        "donnees": {
            "source": "Service", "evenement": 7036, "enregistrement": 7, "ordinateur": "PC1",
            "utilisateur": None, "journal": "Logs/System.evtx", "resume": "Le service démarre.",
            "valeurs": "Spouleur\ndémarre", "recupere": False,
        },
    }]  # fmt: skip


def test_deux_dates(analyser):
    ecriture = "Content Modification Time"
    _, constats = analyser(
        evenement(10), evenement(10.4, ecriture), evenement(20, numero=8),
        evenement(80, ecriture, numero=8),
    )  # fmt: skip
    assert [(c["donnees"]["enregistrement"], c["type_date"]) for c in constats] == [
        (7, "creation"), (8, "creation"), (8, "ecriture"),
    ]  # fmt: skip


def test_date_absente(analyser):
    _, constats = analyser(evenement(-11_644_473_600, date_time={"timestamp": 0}))
    assert constats[0]["date"] is None


def test_recupere(analyser):
    _, constats = analyser(evenement(tag={"labels": ["recovered"]}))
    assert constats[0]["donnees"]["recupere"] is True


def test_incomplet(analyser):
    etat, constats = analyser(evenement(), illisibles=3)
    assert etat["etat"] == "partielle" and "3 enregistrements illisibles" in etat["message"]
    assert len(constats) == 1


def test_limite(analyser):
    etat, constats = analyser(*(evenement(numero=n) for n in range(5)), limite=3)
    assert etat["etat"] == "partielle" and "3 événements" in etat["message"]
    assert len(constats) == 3


def test_aucun_evenement(analyser):
    etat, _ = analyser()
    assert etat["etat"] == "echouee" and ".evtx" in etat["message"]


def test_plaso_en_erreur(analyser):
    etat, _ = analyser(evenement(), code=1)
    assert etat["etat"] == "echouee" and "log2timeline" in etat["message"]


def test_parametre_negatif(monkeypatch):
    monkeypatch.setattr(psort, "_chercher", lambda *a: "texte")
    assert psort._chercher_sans_arret(None, "f", "s", -1) is None
    assert psort._chercher_sans_arret(None, "f", "s", 1833) == "texte"


def test_outil_bloque_est_arrete(tmp_path, monkeypatch):
    """Plaso peut rester bloqué après une erreur, avec des processus encore vivants."""
    monkeypatch.setattr(echange, "DELAI_COMMANDE", 0.5)
    script = tmp_path / "bloque"
    script.write_text(f"#!/bin/sh\n{sys.executable} -c 'import time; time.sleep(60)' &\nwait\n")
    script.chmod(0o755)
    assert echange.lancer("bloque", script, [], tmp_path)["code"] is None
