import hashlib
import json
import struct
import uuid

import pytest

from moteur_zeek import moteur
from moteur_zeek.echange import Dossiers, parcourir

IDENTIFIANT = str(uuid.uuid4())
FAUX = """#!/bin/sh
# Remplace Zeek : rend les journaux préparés et garde la taille de ce qu'il a reçu.
dossier=$(dirname "$0")
cp "$dossier"/journaux/* . 2>/dev/null
wc -c <"$4" >"$dossier/recu"
exit "$(cat "$dossier/code" 2>/dev/null || echo 0)"
"""


def pcap(paquets=2, ordre="<"):
    entete = struct.pack(ordre + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return entete + (struct.pack(ordre + "IIII", 1, 0, 60, 60) + b"x" * 60) * paquets


def pcapng(paquets=2, ordre="<"):
    def bloc(genre, corps):
        longueur = struct.pack(ordre + "I", 12 + len(corps))
        return struct.pack(ordre + "I", genre) + longueur + corps + longueur

    section = struct.pack(ordre + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    interface = struct.pack(ordre + "HHI", 1, 0, 0)
    paquet = struct.pack(ordre + "IIIII", 0, 0, 1, 60, 60) + b"x" * 60
    return bloc(0x0A0D0D0A, section) + bloc(1, interface) + bloc(6, paquet) * paquets


def ligne(**champs):
    return {
        "ts": "2024-10-28T19:50:26.020800Z", "uid": "C1", "id.orig_h": "192.168.1.5",
        "id.orig_p": 53796, "id.resp_h": "192.0.2.7", "id.resp_p": 80,
    } | champs  # fmt: skip


@pytest.fixture
def d(tmp_path):
    dossiers = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    for dossier in vars(dossiers).values():
        dossier.mkdir()
    return dossiers


@pytest.fixture
def outil(tmp_path):
    dossier = tmp_path / "zeek"
    (dossier / "bin" / "journaux").mkdir(parents=True)
    (dossier / "VERSION").write_text("9.0.2\n")
    (dossier / "bin" / "zeek").write_text(FAUX)
    (dossier / "bin" / "zeek").chmod(0o755)
    return dossier


@pytest.fixture
def analyser(d, outil):
    def _analyser(contenu, **journaux):
        for nom, lignes in journaux.items():
            (outil / "bin" / "journaux" / f"{nom}.log").write_text(
                "".join(json.dumps(x) + "\n" for x in lignes)
            )
        (d.copies / "essai.pcap").write_bytes(contenu)
        demande = {
            "version": 1, "fichier": "essai.pcap", "sha256": hashlib.sha256(contenu).hexdigest(),
        }  # fmt: skip
        (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
        parcourir(d, moteur.Zeek(outil).analyser)
        resultat = d.resultats / IDENTIFIANT
        assert not (resultat / "travail").exists()
        constats = resultat / "constats.jsonl"
        return (
            json.loads((resultat / "etat.json").read_text()),
            [json.loads(x) for x in constats.read_text().splitlines()] if constats.exists() else [],
        )

    return _analyser


def test_journaux_convertis(analyser):
    etat, constats = analyser(
        pcap(),
        conn=[ligne(proto="tcp", orig_bytes=531, duration=15.0)],
        http=[ligne(method="GET", uri="/?id=1' OR '1'='1", resp_fuids=["F1", "F2"])],
        smtp=[ligne(mailfrom="a@exemple.test")],
        packet_filter=[{"ts": "2026-12-22T08:00:00Z", "node": "zeek"}],
    )
    assert etat == {
        "etat": "terminee", "message": "Paquets lus : 2. Connexions : 1.", "essais": 1,
    }  # fmt: skip
    flux, web, courriel = constats
    assert web["type"] == "echange_web" and web["date"] == "2024-10-28T19:50:26.020800Z"
    assert web["sources"] == [{"fichier": "bruts/http.log", "ligne": 0}]
    assert web["donnees"]["adresse"] == "/?id=1' OR '1'='1"
    assert web["donnees"]["fichiers_recus"] == "F1, F2" and web["donnees"]["statut"] is None
    assert courriel["type"] == "echange" and courriel["donnees"]["journal"] == "smtp"
    assert courriel["donnees"]["details"] == "mailfrom : a@exemple.test"
    assert flux["type"] == "flux" and flux["donnees"]["octets_envoyes"] == 531
    assert flux["donnees"]["port_destination"] == 80


@pytest.mark.parametrize("ordre", "<>")
@pytest.mark.parametrize("genre", [pcap, pcapng])
def test_capture_coupee(analyser, outil, genre, ordre):
    etat, _ = analyser(genre(3, ordre)[:-10], conn=[ligne()])
    assert etat["etat"] == "partielle"
    assert "Paquets lus : 2." in etat["message"] and "coupée" in etat["message"]
    assert int((outil / "bin" / "recu").read_text()) == len(genre(2, ordre))


@pytest.mark.parametrize("ordre", "<>")
@pytest.mark.parametrize("genre", [pcap, pcapng])
def test_capture_entiere(analyser, genre, ordre):
    etat, _ = analyser(genre(3, ordre), conn=[ligne()])
    assert etat["etat"] == "terminee" and "Paquets lus : 3." in etat["message"]


def test_longueur_impossible(analyser):
    paquet = struct.pack("<IIII", 1, 0, 0xFFFFFFFF, 60)
    etat, _ = analyser(pcap(1) + paquet + b"x" * 60, conn=[ligne()])
    assert etat["etat"] == "partielle" and "Paquets lus : 1." in etat["message"]


@pytest.mark.parametrize("contenu", [b"", b"bonjour", b"\xd4\xc3\xb2\xa1"])
def test_fichier_refuse(analyser, contenu):
    etat, _ = analyser(contenu)
    assert etat["etat"] == "echouee" and ".pcapng" in etat["message"]


def test_capture_vide(analyser):
    etat, constats = analyser(pcap(0))
    assert etat["etat"] == "terminee" and "Paquets lus : 0." in etat["message"] and not constats


def test_arret_de_zeek(analyser, outil):
    (outil / "bin" / "code").write_text("1")
    assert analyser(pcap())[0]["etat"] == "echouee"


def test_arret_de_zeek_en_cours(analyser, outil):
    (outil / "bin" / "code").write_text("1")
    etat, constats = analyser(pcap(), conn=[ligne()])
    assert etat["etat"] == "partielle" and "avant la fin" in etat["message"] and constats


def test_valeur_tres_longue(analyser):
    _, constats = analyser(pcap(), http=[ligne(uri="A" * 50_000)])
    assert len(constats[0]["donnees"]["adresse"]) < 2100


def test_maximum_annonce(analyser, monkeypatch):
    """Les journaux les plus courts restent entiers, et le message nomme ceux qui sont coupés."""
    monkeypatch.setattr(moteur, "CONSTATS_MAX", 3)
    etat, constats = analyser(
        pcap(), conn=[ligne()] * 4, dns=[ligne(query="a")] * 3, http=[ligne(uri="/")]
    )
    assert [c["type"] for c in constats] == ["echange_web", "nom_demande", "nom_demande"]
    assert "noms demandés, 2 sur 3 ; connexions réseau, 0 sur 4." in etat["message"]
