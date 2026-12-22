import hashlib
import io
import json
import struct
import sys
import uuid
import zipfile
from itertools import permutations
from pathlib import Path

import pytest

from moteur_plaso import echange, psort
from moteur_plaso.echange import Dossiers, parcourir
from moteur_plaso.journaux import rendre_visible
from moteur_plaso.moteur import Conversion, Plaso

IDENTIFIANT = str(uuid.uuid4())
FAUX = {
    "log2timeline": 'echo x > chronologie.plaso; exit "$(cat "$ici/code")"',
    "pinfo": 'cat "$ici/compteurs"',
    "python": 'case "$2" in *psort) cp "$ici/reponse" chronologie.jsonl;'
    ' echo "$SQLITE_TMPDIR" > "$ici/tri" ;;'
    ' *) cat "$ici/complements" ;; esac',
}


def journal(presents=2, bloc=b"ElfChnk\0") -> bytes:
    """Un journal qui annonce deux blocs."""
    entete = bytearray(4096)
    entete[:8] = b"ElfFile\0"
    struct.pack_into("<H", entete, 42, 2)
    return bytes(entete) + bloc.ljust(65536, b"\0") * presents


def archive(**journaux: bytes) -> bytes:
    sortie = io.BytesIO()
    with zipfile.ZipFile(sortie, "w") as z:
        for nom, contenu in journaux.items():
            z.writestr(f"Logs/{nom}.evtx", contenu)
    return sortie.getvalue()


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

    def _analyser(*evenements, illisibles=0, complements=(), code=0, limite=100, copie=None):
        (outils / "complements").write_text("".join(json.dumps(c) + "\n" for c in complements))
        (outils / "code").write_text(str(code))
        (outils / "reponse").write_text("".join(json.dumps(e) + "\n" for e in evenements))
        compteurs = {"parsers": {"total": len(evenements)} if evenements else {}}
        if illisibles:
            compteurs["warnings_by_parser"] = {"winevtx": illisibles}
            compteurs["warnings_by_path_spec"] = {
                "type: OS, location: /copies/logs.zip\ntype: ZIP, location: /Logs/RDP.evtx\n": 3
            }
        (outils / "compteurs").write_text(json.dumps({"storage_counters": compteurs}))
        contenu = journal() if copie is None else copie
        (d.copies / "logs.zip").write_bytes(contenu)
        demande = {
            "version": 1, "fichier": "logs.zip", "sha256": hashlib.sha256(contenu).hexdigest(),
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

    assert "Logs/RDP.evtx" in etat["message"]


@pytest.mark.parametrize(
    ("copie", "abimes"),
    [
        (journal(presents=1), "logs.zip"),
        (journal(bloc=b"abime"), "logs.zip"),
        (archive(bon=journal(), coupe=journal(presents=1), autre=b"x"),
         "Logs/coupe.evtx, Logs/autre.evtx"),
        (archive(bon=journal()), None),
    ],
)  # fmt: skip
def test_journal_coupe(analyser, copie, abimes):
    """Plaso rend ce qu'il a pu lire, sans dire qu'il en manque."""
    etat, constats = analyser(evenement(), copie=copie)
    assert etat["etat"] == ("partielle" if abimes else "terminee") and len(constats) == 1
    assert f"Illisible ou coupé : {abimes}." in etat["message"] or not abimes


XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="RdpCoreTS"/><EventID>131</EventID><Level>4</Level>
<TimeCreated SystemTime="2021-12-16T10:19:07.348731900Z"/><EventRecordID>40253</EventRecordID>
<Computer>mssql01</Computer><Security UserID="S-1-5-20"/></System>
<EventData><Data Name="ConnType">TCP</Data><Data Name="ClientIP">10.23.123.11</Data></EventData>
</Event>"""


def complement(xml=XML, ecrit_le="2021-12-16T10:19:07.900000"):
    return {"journal": "Logs/RDP.evtx", "rang": 3, "ecrit_le": ecrit_le, "xml": xml}


def test_enregistrement_lu_a_part(analyser):
    etat, (ajoute, _) = analyser(evenement(), illisibles=1, complements=[complement()])
    assert etat["etat"] == "terminee" and "hors Plaso" in etat["message"]
    assert ajoute == {
        "type": "evenement", "date": "2021-12-16T10:19:07.348731+00:00", "type_date": "creation",
        "sources": [{"fichier": "bruts/complements.jsonl", "ligne": 0}],
        "donnees": {
            "source": "RdpCoreTS", "evenement": 131, "enregistrement": 40253,
            "ordinateur": "mssql01", "utilisateur": "S-1-5-20", "journal": "Logs/RDP.evtx",
            "resume": "", "valeurs": "TCP\n10.23.123.11", "recupere": False,
            "lecture": "hors Plaso",
        },
    }  # fmt: skip


def test_date_d_ecriture_eloignee(analyser):
    tard = complement(ecrit_le="2021-12-17T00:00:00")
    _, constats = analyser(evenement(), illisibles=1, complements=[tard])
    assert [c["type_date"] for c in constats[:2]] == ["creation", "ecriture"]


@pytest.mark.parametrize("xml", [None, "", "<Event", "<a/>"])
def test_complement_illisible(analyser, xml):
    lignes = [complement(), complement(xml)]
    etat, constats = analyser(evenement(), illisibles=2, complements=lignes)
    assert etat["etat"] == "partielle" and len(constats) == 2
    assert "1 enregistrements illisibles" in etat["message"]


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


def test_dossiers_que_l_archive_ne_declare_pas(tmp_path):
    copie, travail = tmp_path / "logs.zip", tmp_path / "travail"
    travail.mkdir()
    with zipfile.ZipFile(copie, "w") as z:
        for nom in ("racine.evtx", "a/b/Security.evtx", "c/", "c/System.evtx"):
            z.writestr(nom, nom)
    avant = copie.read_bytes()
    lue = rendre_visible(copie, travail)
    assert copie.read_bytes() == avant and lue.parent == travail
    with zipfile.ZipFile(lue) as z:
        assert sorted(z.namelist()) == [
            "a/", "a/b/", "a/b/Security.evtx", "c/", "c/System.evtx", "racine.evtx",
        ]  # fmt: skip
        assert z.read("a/b/Security.evtx") == b"a/b/Security.evtx"
    assert rendre_visible(lue, travail) == lue


def test_psort_trie_dans_le_dossier_de_travail(analyser, monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_TMPDIR", "/tmp")
    analyser(evenement())
    recu = Path((tmp_path / "outils" / "tri").read_text().strip())
    assert recu.name == "travail" and recu.parent.parent == tmp_path / "resultats"


def test_un_message_introuvable_n_est_cherche_qu_une_fois():
    demandes = []

    class Aide:
        chercher = psort._retenir(lambda self, *a: demandes.append(a))

    aide = Aide()
    assert [aide.chercher("f", "s", n) for n in (1, 1, 2)] == [None] * 3
    assert demandes == [("f", "s", 1), ("f", "s", 2)]


def test_copies_dans_tous_les_ordres(tmp_path):
    """Une copie identique est réunie à l'original, une copie différente est gardée."""
    recupere = {"tag": {"labels": ["recovered"]}}
    dates = ("Content Modification Time", "Creation Time")
    copies = (evenement(), evenement(**recupere), evenement(hostname="ANCIEN", **recupere))
    lignes = [e | {"timestamp_desc": d} for e in copies for d in dates]
    attendus = [("ANCIEN", True, "creation"), ("PC1", False, "creation")]
    sortie = tmp_path / "chronologie.jsonl"
    for ordre in permutations(lignes, len(lignes)):
        sortie.write_text("".join(json.dumps(e) + "\n" for e in ordre))
        lus = [
            (c["donnees"]["ordinateur"], c["donnees"]["recupere"], c["type_date"])
            for c in Conversion(sortie)
        ]
        assert lus == attendus
