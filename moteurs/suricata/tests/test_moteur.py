import hashlib
import json
import struct
import uuid

import pytest

from moteur_suricata import moteur
from moteur_suricata.echange import Dossiers, parcourir

IDENTIFIANT = str(uuid.uuid4())
FAUX = """#!/bin/sh
# Remplace Suricata : rend les alertes préparées et le nombre de règles chargées.
dossier=$(dirname "$0")
cp "$dossier/alertes.jsonl" "$dossier/suricata.log" .
wc -c <"$6" >"$dossier/recu"
exit "$(cat "$dossier/code" 2>/dev/null || echo 0)"
"""
PCAP = (
    struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    + (struct.pack("<IIII", 1, 0, 60, 60) + b"x" * 60) * 2
)


def alerte(gravite=1, sid=9000001, **champs):
    return {
        "timestamp": "2024-10-28T20:50:46.217781+0100", "pcap_cnt": 44, "event_type": "alert",
        "src_ip": "192.0.2.7", "src_port": 80, "dest_ip": "192.168.1.5", "dest_port": 57524,
        "proto": "TCP", "app_proto": "http",
        "alert": {
            "gid": 1, "signature_id": sid, "rev": 2, "signature": "Injection SQL",
            "category": "Web Application Attack", "severity": gravite,
            "metadata": {"mitre_technique_id": ["T1190"]},
        },
        "http": {"url": "/?id=1' UNION SELECT", "http_method": "GET"},
        "flow": {
            "src_ip": "192.168.1.5", "src_port": 57524, "dest_ip": "192.0.2.7", "dest_port": 80,
        },
    } | champs  # fmt: skip


@pytest.fixture
def d(tmp_path):
    dossiers = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    for dossier in vars(dossiers).values():
        dossier.mkdir()
    return dossiers


@pytest.fixture
def outil(tmp_path):
    dossier = tmp_path / "suricata"
    dossier.mkdir()
    (dossier / "suricata").write_text(FAUX)
    (dossier / "suricata").chmod(0o755)
    (dossier / "DATE").write_text("2026-12-22\n")
    (dossier / "VERSION").write_text("8.0.9\n")
    (dossier / "toutes.rules").write_text("alert ...\n")
    (dossier / "suricata.log").write_text(
        "Info: detect: 1 rule files processed. 42 rules successfully loaded, 3 rules failed, 0\n"
    )
    return dossier


@pytest.fixture
def analyser(d, outil):
    def _analyser(*alertes, contenu=PCAP):
        (outil / "alertes.jsonl").write_text("".join(json.dumps(a) + "\n" for a in alertes))
        (d.copies / "essai.pcap").write_bytes(contenu)
        demande = {
            "version": 1, "fichier": "essai.pcap", "sha256": hashlib.sha256(contenu).hexdigest(),
        }  # fmt: skip
        (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
        parcourir(d, moteur.Suricata(outil / "suricata", outil / "c.yaml", outil).analyser)
        resultat = d.resultats / IDENTIFIANT
        assert not (resultat / "travail").exists()
        constats = resultat / "constats.jsonl"
        return (
            json.loads((resultat / "etat.json").read_text()),
            [json.loads(x) for x in constats.read_text().splitlines()] if constats.exists() else [],
        )

    return _analyser


def test_alertes_converties(analyser, d):
    etat, constats = analyser(alerte(3, 1), alerte(1, 2), alerte(2, 3))
    assert etat["etat"] == "terminee"
    assert etat["message"] == (
        "Paquets lus : 2. 42 règles Emerging Threats Open du 2026-12-22."
    )  # fmt: skip
    assert [c["donnees"]["gravite"] for c in constats] == ["high", "medium", "low"]
    assert constats[0]["sources"] == [{"fichier": "bruts/alertes.jsonl", "ligne": 1}]
    assert constats[0]["date"] == "2024-10-28T19:50:46.217781Z"
    donnees = constats[0]["donnees"]
    # Le paquet va du serveur au client, mais c'est le client qui a ouvert la connexion.
    assert donnees["origine"] == "192.168.1.5" and donnees["port_destination"] == 80
    assert donnees["id_regle"] == "1:2:2" and donnees["techniques"] == "T1190"
    assert "http.url : /?id=1' UNION SELECT" in donnees["details"] and donnees["paquet"] == 44
    manifeste = json.loads((d.resultats / IDENTIFIANT / "manifeste.json").read_text())
    assert manifeste["regles"]["refusees"] == 3 and manifeste["version"] == "8.0.9"


def test_aucune_alerte(analyser):
    etat, constats = analyser()
    assert etat["etat"] == "terminee" and "ne prouve pas" in etat["message"] and not constats


def test_capture_coupee(analyser, outil):
    etat, _ = analyser(alerte(), contenu=PCAP[:-10])
    assert etat["etat"] == "partielle" and "coupée" in etat["message"]
    assert int((outil / "recu").read_text()) == len(PCAP) - 76


def test_capture_vide(analyser):
    etat, _ = analyser(contenu=PCAP[:24])
    assert etat["etat"] == "echouee" and "aucun paquet" in etat["message"]


def test_aucune_regle_chargee(analyser, outil):
    (outil / "suricata.log").write_text("Warning: no rules were loaded!\n")
    etat, _ = _echec(analyser)
    assert "aucune règle" in etat["message"]


def test_arret_de_suricata(analyser, outil):
    (outil / "code").write_text("1")
    _echec(analyser)


def test_fichier_refuse(analyser):
    etat, _ = _echec(analyser, contenu=b"bonjour")
    assert ".pcapng" in etat["message"]


def test_les_plus_graves_d_abord(analyser, monkeypatch):
    monkeypatch.setattr(moteur, "CONSTATS_MAX", 2)
    etat, constats = analyser(alerte(3), alerte(3), alerte(1))
    assert [c["donnees"]["gravite"] for c in constats] == ["high", "low"]
    assert "2 alertes les plus graves sur 3" in etat["message"]


def test_details_tres_longs(analyser):
    _, constats = analyser(alerte(http={"url": "A" * 50_000}))
    assert len(constats[0]["donnees"]["details"]) < 2100


def _echec(analyser, **options):
    etat, constats = analyser(alerte(), **options)
    assert etat["etat"] == "echouee" and not constats
    return etat, constats
