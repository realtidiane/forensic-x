import hashlib
import json
import os
from uuid import UUID, uuid4

import httpx2
import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg_pool import ConnectionPool

from forensicx_noyau.api import Contexte, creer_application
from forensicx_noyau.registre import Registre
from forensicx_noyau.suivi import Suivi

SHA = "ab" * 32
AFFAIRE, PREUVE, COPIE = uuid4(), uuid4(), uuid4()


class FauxRegistre:
    """Répond comme le registre : « fatou » est analyste de l'affaire, personne d'autre."""

    def __init__(self):
        self.demandes, self.fins, self.panne = [], [], False
        self.exports, self.code_export, self.annulations = [], 201, []
        self.avance, self.extraits = 0, []
        self.autres_preuves, self.avis = [], []
        self.phrases, self.rapports, self.code_rapport = [], [], 201
        self.essai = False
        self.decisions, self.envois, self.code_envoi = [], [], 204

    def autoriser(self, oui: bool):
        self.decisions.append({
            "sequence": 500 + len(self.decisions), "motif": "essai", "details": {},
            "action": "assistant_autorise" if oui else "assistant_retire",
        })  # fmt: skip

    def __call__(self, requete: httpx2.Request) -> httpx2.Response:
        if self.panne:
            raise httpx2.ConnectError("arrêté")
        if requete.url.path.startswith("/interne/"):
            if requete.headers["X-Forensicx-Secret"] != "secret":
                return httpx2.Response(401, json={"detail": "Service inconnu."})
            if requete.method == "PUT":
                assert requete.headers["Authorization"] == "Bearer fatou"
                contenu = requete.read()
                assert requete.headers["Content-Length"] == str(len(contenu))
                self.extraits.append(dict(requete.url.params) | {"contenu": contenu})
                return httpx2.Response(201, json={"id": str(PREUVE), "avertissement": None})
            self.fins.append((requete.url.path.split("/")[3], json.loads(requete.content)))
            return httpx2.Response(204)
        if requete.headers.get("Authorization") != "Bearer fatou":
            return httpx2.Response(404, json={"detail": "Introuvable."})
        if requete.url.path == "/api/moi":
            return httpx2.Response(200, json={"nom": "Fatou <b>Sow</b>"})
        if requete.url.path == "/api/affaires" and requete.method == "GET":
            return httpx2.Response(200, json=[{"id": str(AFFAIRE)}])
        if requete.url.path.endswith("/historique"):
            return httpx2.Response(200, json=[
                {"sequence": 1, "action": "affaire_ouverte", "motif": "=1+1", "details": {"a": "é"}}
            ] + [
                {"sequence": n, "action": f"lien_{a['decision']}", "motif": a["motif"],
                 "acteur": "Fatou (fatou)", "date_utc": "2026-12-22T10:00:00Z",
                 "details": {k: a[k] for k in ("genre", "valeur", "sha256")}}
                for n, a in enumerate(self.avis, 2)
            ] + self.phrases + self.decisions + [
                {"sequence": 900 + n, "action": "rapport_valide", "motif": r["motif"],
                 "details": {"sha256": r["sha256"]}}
                for n, r in enumerate(self.rapports)
            ])  # fmt: skip
        if requete.method == "GET":
            return httpx2.Response(200, json={
                "id": str(AFFAIRE), "reference": "2026/12 été", "intitule": "Essai",
                "essai": self.essai,
                "preuves": [{"id": str(PREUVE), "nom": "../m.raw", "avance_s": self.avance},
                            *self.autres_preuves],
            })  # fmt: skip
        if requete.url.path.endswith("/exports"):
            self.exports.append(json.loads(requete.content))
            return httpx2.Response(self.code_export, json={"detail": "Rôle requis."})
        if requete.url.path.endswith("/liens"):
            self.avis.append(json.loads(requete.content))
            return httpx2.Response(204)
        if requete.url.path.endswith("/phrases"):
            p = json.loads(requete.content)
            p["constats"] = " ".join(f"{c['analyse_id']}/{c['numero']}" for c in p["constats"])
            self.phrases.append({
                "sequence": 100 + len(self.phrases), "action": "phrase_ajoutee",
                "motif": p.pop("texte"), "acteur": "Fatou (fatou)",
                "date_utc": "2026-12-22T10:00:00+00:00", "details": p,
            })  # fmt: skip
            return httpx2.Response(204)
        if requete.url.path.endswith("/retrait"):
            self.phrases.append({
                "sequence": 100 + len(self.phrases), "action": "phrase_retiree", "motif": "x",
                "details": {"phrase_id": requete.url.path.split("/")[5]},
            })  # fmt: skip
            return httpx2.Response(204)
        if requete.url.path.endswith("/rapports"):
            if self.code_rapport == 201:
                self.rapports.append(json.loads(requete.content))
            return httpx2.Response(
                self.code_rapport,
                json={"avertissement": None, "detail": "Rôle requis : responsable."},
            )
        if requete.url.path.endswith("/assistant/envois"):
            if self.code_envoi == 204:
                self.envois.append(json.loads(requete.content))
                self.decisions.append({
                    "sequence": 500 + len(self.decisions), "action": "assistant_envoi",
                    "motif": "x", "details": self.envois[-1],
                })  # fmt: skip
            return httpx2.Response(self.code_envoi, json={"detail": "Rôle requis : analyste."})
        if requete.url.path.endswith("/annulation"):
            self.annulations.append(json.loads(requete.content)["motif"])
            return httpx2.Response(204)
        self.demandes.append(json.loads(requete.content))
        return httpx2.Response(201, json={
            "affaire_id": str(AFFAIRE), "preuve_id": str(PREUVE), "nom": "m.raw", "sha256": SHA,
            "fichier": f"{COPIE}/m.raw",
        })  # fmt: skip


@pytest.fixture
def registre():
    return FauxRegistre()


@pytest.fixture
def analyses(tmp_path):
    for outil in (
        "volatility",
        "hayabusa",
        "plaso",
        "zeek",
        "suricata",
        "sleuthkit",
        "web",
        "programme",
        "extraction",
    ):
        for dossier in ("demandes", "resultats"):
            (tmp_path / outil / dossier).mkdir(parents=True)
    return tmp_path


@pytest.fixture
def pool():
    serveur = os.environ["FORENSICX_TEST_BASE"]
    nom = f"fxn_test_{os.getpid()}_{os.urandom(4).hex()}"
    with psycopg.connect(serveur, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(nom)))
        yield ConnectionPool(
            make_conninfo(serveur, dbname=nom), min_size=1, max_size=4, open=False,
            kwargs={"autocommit": True},
        )  # fmt: skip
        admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(nom)))


@pytest.fixture
def contexte(pool, registre, analyses):
    client = httpx2.Client(transport=httpx2.MockTransport(registre), base_url="http://registre")
    return Contexte(pool, Registre(client, "secret"), analyses, "secret-administration")


@pytest.fixture
def client(contexte):
    app = creer_application(lambda: contexte, suivre=False)
    with TestClient(app, headers={"Authorization": "Bearer fatou"}) as c:
        yield c


@pytest.fixture
def suivi(client, contexte):
    return Suivi(contexte.pool, contexte.registre, contexte.analyses)


@pytest.fixture
def analyse(client) -> str:
    r = client.post(
        "/api/analyses", json={"copie_id": str(COPIE), "outil": "volatility", "motif": "essai"}
    )
    assert r.status_code == 201, r.text
    return str(UUID(r.json()["id"]))


def constat(type="processus", **donnees):
    return {
        "type": type, "date": "2025-03-06T17:59:20+00:00", "type_date": "creation",
        "sources": [{"fichier": "bruts/windows.pslist.json", "ligne": 0}],
        "donnees": {"pid": 4, "nom": "System"} | donnees,
    }  # fmt: skip


@pytest.fixture
def repondre(analyses, analyse):
    """Écrit les fichiers d'un moteur pour l'analyse demandée."""

    def _repondre(*constats, etat="terminee", message="", brut=None, **manifeste):
        return ecrire_resultat(
            analyses / "volatility" / "resultats" / analyse,
            *constats, etat=etat, message=message, brut=brut, **manifeste,
        )  # fmt: skip

    return _repondre


def ecrire_resultat(dossier, *constats, etat="terminee", message="", brut=None, **manifeste):
    dossier.mkdir(exist_ok=True)
    lignes = brut or "".join(json.dumps(c) + "\n" for c in constats).encode()
    (dossier / "constats.jsonl").write_bytes(lignes)
    contenu = {
        "version": "2.28.2", "sha256_entree": SHA,
        "sha256_sorties": {"constats.jsonl": hashlib.sha256(lignes).hexdigest()},
    } | manifeste  # fmt: skip
    (dossier / "manifeste.json").write_text(json.dumps(contenu))
    (dossier / "etat.json").write_text(json.dumps({"etat": etat, "message": message}))
    return dossier
