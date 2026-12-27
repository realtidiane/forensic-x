"""Keycloak, le registre et le noyau sont imités. Le vrai Keycloak est essayé par deploiement/."""

import json
import re
import time
from uuid import uuid4

import httpx2
import pytest
from fastapi.testclient import TestClient

from forensicx_administration.api import Contexte, api, creer_application, personnel
from forensicx_administration.comptes import Comptes
from forensicx_administration.plateforme import Noyau, Registre


class FauxKeycloak:
    def __init__(self):
        self.comptes, self.roles, self.appels, self.panne = {}, {}, [], None
        maintenant = int(time.time() * 1000)

        def appareil(cle, cree, expire):
            confiance = {"nom": "Chrome sur Windows", "expire": maintenant + expire, "acces": "x"}
            return {
                "id": cle, "type": "forensicx-appareil", "createdDate": maintenant + cree,
                "credentialData": json.dumps(confiance),
            }  # fmt: skip

        self.moyens = [
            {"id": "c1", "type": "otp", "createdDate": maintenant - 5000},
            {"id": "c2", "type": "password", "createdDate": maintenant - 4000},
            appareil("a1", -1000, 60_000),
            appareil("perime", -1000, -1),
            appareil("avant-le-mot-de-passe", -4500, 60_000),
        ]
        self.chef = self.ajouter("chef", "administrateur")
        self.awa = self.ajouter("awa", "analyste")
        self.service = self.ajouter("service-account-forensicx-administration")

    def ajouter(self, nom, *roles):
        sujet = str(uuid4())
        self.comptes[sujet] = {
            "id": sujet, "username": nom, "firstName": nom.title(), "lastName": "Essai",
            "email": f"{nom}@exemple.test", "enabled": True, "createdTimestamp": 1_790_000_000_000,
            "attributes": {"garde": ["oui"]},
        }  # fmt: skip
        self.roles[sujet] = set(roles)
        return sujet

    def __call__(self, r: httpx2.Request) -> httpx2.Response:
        if r.url.path.endswith("/token"):
            return httpx2.Response(200, json={"access_token": "service", "expires_in": 300})
        assert r.headers["Authorization"] == "Bearer service"
        chemin = r.url.path.removeprefix("/admin/realms/forensicx")
        corps = json.loads(r.content) if r.content else None
        if r.method != "GET":
            self.appels.append((r.method, chemin, corps))
            if self.panne and re.search(self.panne, f"{r.method} {chemin}"):
                return httpx2.Response(500, json={})
        return self.repondre(r.method, chemin.strip("/").split("/"), dict(r.url.params), corps)

    def repondre(self, methode, c, params, corps):
        def ok(contenu=None):
            return httpx2.Response(200, json=contenu)

        match (methode, *c):
            case ("GET", "users"):
                cle = {"username": "username", "email": "email"}
                filtre = next(((cle[k], v) for k, v in params.items() if k in cle), None)
                return ok([
                    u for u in self.comptes.values() if not filtre or u[filtre[0]] == filtre[1]
                ])  # fmt: skip
            case ("POST", "users"):
                sujet = self.ajouter(corps["username"])
                self.comptes[sujet] |= {k: v for k, v in corps.items() if k != "credentials"}
                return httpx2.Response(201, headers={"Location": f"http://kc/users/{sujet}"})
            case ("GET", "roles", role, "users"):
                return ok([self.comptes[s] for s, r in self.roles.items() if role in r])
            case ("GET", "roles", role):
                return ok({"id": role, "name": role})
            case ("GET", "clients"):
                return ok([{"id": "interface"}])
            case ("GET", "events") | ("GET", "clients", _, "user-sessions"):
                return ok([])
            case ("GET", "attack-detection", _, _, _):
                return ok({"numFailures": 5, "disabled": True})
            case ("GET", "users", sujet) if sujet in self.comptes:
                return ok(self.comptes[sujet])
            case ("PUT", "users", sujet):
                # Comme Keycloak : un champ absent de la demande garde sa valeur.
                self.comptes[sujet] = self.comptes[sujet] | corps
                return ok()
            case ("GET", "users", _, "credentials"):
                return ok(self.moyens)
            case ("GET", "users", _, "sessions"):
                return ok([])
            case ("GET", "users", sujet, "role-mappings", "realm"):
                return ok([{"name": n} for n in [*self.roles[sujet], "default-roles-forensicx"]])
            case (("POST" | "DELETE"), "users", sujet, "role-mappings", "realm"):
                noms = {r["name"] for r in corps}
                self.roles[sujet] = (
                    self.roles[sujet] | noms if methode == "POST" else self.roles[sujet] - noms
                )
                return ok()
            case ("GET", *_):
                return httpx2.Response(404, json={})
        return ok()


class FauxRegistre:
    def __init__(self, keycloak):
        self.keycloak, self.journal, self.code = keycloak, [], 201

    def __call__(self, r):
        nom = r.headers["Authorization"].removeprefix("Bearer ")
        if r.url.path == "/api/moi":
            if nom == "faux":
                return httpx2.Response(401, json={"detail": "Connexion requise."})
            sujet = getattr(self.keycloak, nom)
            # Le jeton garde les rôles du moment de la connexion.
            roles = ["administrateur"] if nom == "chef" else ["analyste"]
            return httpx2.Response(200, json={"sujet": sujet, "roles": roles})
        assert r.headers["X-Forensicx-Secret"] == "secret"
        if r.url.path.endswith("/etat"):
            return httpx2.Response(200, json={
                "ouvertes": 1, "affaires_par_compte": {self.keycloak.awa: 2},
                "disques": [{"nom": "Originaux", "disque": 1, "total": 10, "libre": 4}],
            })  # fmt: skip
        if self.code == 201:
            self.journal.append(json.loads(r.content) | {"appels": len(self.keycloak.appels)})
        return httpx2.Response(self.code, json={"avertissement": None, "detail": "Refus."})


@pytest.fixture
def keycloak():
    return FauxKeycloak()


@pytest.fixture
def registre(keycloak):
    return FauxRegistre(keycloak)


@pytest.fixture
def noyau():
    return {"code": 200}


@pytest.fixture
def client(keycloak, registre, noyau):
    def repondre_noyau(r):
        return httpx2.Response(noyau["code"], json={
            "detail": "arrêté", "moteurs": [],
            "disques": [{"nom": "Résultats", "disque": 1, "total": 10, "libre": 4}],
        })  # fmt: skip

    def faux(reponse):
        return httpx2.Client(transport=httpx2.MockTransport(reponse), base_url="http://faux")

    contexte = Contexte(
        Comptes(faux(keycloak), "x"), Registre(faux(registre), "secret"),
        Noyau(faux(repondre_noyau), "secret"),
    )  # fmt: skip
    return TestClient(creer_application(lambda: contexte))


@pytest.fixture
def chef(client):
    def _appeler(methode, chemin, code, corps=None, qui="chef"):
        r = client.request(
            methode, f"/api/administration{chemin}", json=corps,
            headers={"Authorization": f"Bearer {qui}"},
        )  # fmt: skip
        assert r.status_code == code, r.text
        return r.json()

    return _appeler


FICHE = {
    "prenom": "Fatou", "nom": "Sarr", "courriel": "Fatou@exemple.test", "roles": ["gardien"],
    "motif": "arrivée",
}  # fmt: skip
MOTIF = {"motif": "départ"}
ACTIONS = (
    "desactivation", "reactivation", "reinitialisation", "deverrouillage", "fermeture-sessions",
    "retrait-appareils",
)  # fmt: skip


def test_toutes_les_routes_exigent_un_administrateur(client, keycloak):
    for route in api.routes:
        chemin = route.path.replace("{sujet}", keycloak.awa)
        for methode in route.methods:
            corps = FICHE | {"identifiant": "fatou"}
            assert client.request(methode, chemin, json=corps).status_code == 401
            for qui, code in (("faux", 401), ("awa", 403)):
                entetes = {"Authorization": f"Bearer {qui}"}
                r = client.request(methode, chemin, json=corps, headers=entetes)
                assert r.status_code == code, (methode, chemin)
    assert keycloak.appels == []


@pytest.mark.parametrize("perte", ["desactive", "sans_role"])
def test_administrateur_dechu_aussitot(chef, keycloak, perte):
    """Son jeton reste valable cinq minutes, mais plus ici."""
    if perte == "desactive":
        keycloak.comptes[keycloak.chef]["enabled"] = False
    else:
        keycloak.roles[keycloak.chef] = {"analyste"}
    chef("GET", "/comptes", 403)


def test_creer(chef, keycloak, registre):
    r = chef("POST", "/comptes", 201, FICHE | {"identifiant": "Fatou"})
    assert len(r["mot_de_passe"]) >= 16
    entree = registre.journal[0]
    assert entree["action"] == "compte_cree" and entree["identifiant"] == "fatou"
    assert entree["details"] == {"nom": "Fatou Sarr", "roles": "gardien"}
    assert entree["appels"] == 0, "le journal vient avant l'action"
    assert r["mot_de_passe"] not in json.dumps(registre.journal)
    creation = keycloak.appels[0][2]
    assert creation["credentials"][0]["temporary"] is True
    fatou = next(c for c in chef("GET", "/comptes", 200) if c["identifiant"] == "fatou")
    assert (fatou["roles"], fatou["affaires"]) == (["gardien"], 0)
    chef("POST", "/comptes", 409, FICHE | {"identifiant": "fatou", "courriel": "a@b.test"})
    chef("POST", "/comptes", 409, FICHE | {"identifiant": "fatou2"})
    assert len(registre.journal) == 1


@pytest.mark.parametrize(
    "champs",
    [
        {"roles": []},
        {"roles": ["administrateur", "auditeur"]},
        {"roles": ["realm-admin"]},
        {"identifiant": "service account"},
        {"identifiant": "../chef"},
        {"courriel": "sans-arobase"},
        {"motif": " "},
        {"nom": "a\nb"},
    ],
)
def test_creation_refusee(chef, keycloak, registre, champs):
    chef("POST", "/comptes", 422, FICHE | {"identifiant": "fatou"} | champs)
    assert keycloak.appels == registre.journal == []


def test_modifier(chef, keycloak, registre):
    corps = {
        "prenom": "Awa", "nom": "Ndiaye", "courriel": "awa@exemple.test",
        "roles": ["auditeur", "gardien"], "motif": "mutation",
    }  # fmt: skip
    chef("PATCH", f"/comptes/{keycloak.awa}", 200, corps)
    assert registre.journal[0]["details"] == {
        "nom": "Ndiaye", "nom_avant": "Essai", "roles": "auditeur, gardien",
        "roles_avant": "analyste",
    }  # fmt: skip
    assert keycloak.roles[keycloak.awa] == {"auditeur", "gardien"}
    # Le reste de la fiche Keycloak est gardé.
    assert keycloak.comptes[keycloak.awa]["attributes"] == {"garde": ["oui"]}
    roles = [m for m, chemin, _ in keycloak.appels if "role-mappings" in chemin]
    assert roles == ["DELETE", "POST"], "retirer avant de donner"
    assert keycloak.appels[-1][1].endswith("/logout")
    chef("PATCH", f"/comptes/{keycloak.awa}", 409, corps)


def test_desactiver_et_reactiver(chef, keycloak):
    chemin = f"/comptes/{keycloak.awa}"
    chef("POST", f"{chemin}/desactivation", 200, MOTIF)
    assert keycloak.comptes[keycloak.awa]["enabled"] is False
    assert keycloak.appels[-1][1].endswith("/logout")
    chef("POST", f"{chemin}/desactivation", 409, MOTIF)
    chef("POST", f"{chemin}/reactivation", 200, MOTIF)
    assert keycloak.comptes[keycloak.awa]["enabled"] is True


def test_reinitialiser(chef, keycloak):
    chef("POST", f"/comptes/{keycloak.awa}/reinitialisation", 200, MOTIF)
    faits = [f"{m} {c.rsplit('/', 2)[-1]}" for m, c, _ in keycloak.appels]
    assert faits[:3] == ["POST logout", "PUT reset-password", "DELETE c1"]
    assert not any(c.endswith("/c2") for _, c, _ in keycloak.appels)
    assert any(c.endswith("/a1") for _, c, _ in keycloak.appels), "la confiance ne survit pas"


def test_appareils_de_confiance(chef, keycloak, registre):
    fiche = chef("GET", f"/comptes/{keycloak.awa}", 200)
    assert [(a["id"], a["nom"]) for a in fiche["appareils"]] == [("a1", "Chrome sur Windows")]
    chef("POST", f"/comptes/{keycloak.awa}/retrait-appareils", 200, MOTIF)
    faits = [f"{m} {c.rsplit('/', 1)[-1]}" for m, c, _ in keycloak.appels]
    assert faits == ["DELETE a1", "DELETE perime", "DELETE avant-le-mot-de-passe", "POST logout"]
    assert registre.journal[0]["action"] == "appareils_retires"


def test_chacun_retire_ses_propres_appareils(client, keycloak, registre):
    chemin = "/api/administration/mon-compte/retrait-appareils"
    assert client.post(chemin).status_code == 401
    assert client.post(chemin, headers={"Authorization": "Bearer faux"}).status_code == 401
    awa = {"Authorization": "Bearer awa"}
    # Un autre compte nommé dans la demande est ignoré : seul le jeton dit de qui il s'agit.
    r = client.post(chemin, headers=awa, json={"sujet": keycloak.chef})
    assert r.status_code == 200 and r.json() == {"avertissement": None}
    assert {c.split("/")[2] for _, c, _ in keycloak.appels} == {keycloak.awa}
    assert keycloak.appels[-1][1].endswith("/logout")
    entree = registre.journal[0]
    assert (entree["action"], entree["identifiant"]) == ("appareils_oublies", "awa")
    assert entree["sujet"] == keycloak.awa and entree["appels"] == 0

    keycloak.appels.clear()
    registre.code = 503
    assert client.post(chemin, headers=awa).status_code == 503
    assert keycloak.appels == []


MOI = "/mon-compte"
IDENTITE = {"prenom": "Awa", "nom": "Ndiaye", "courriel": "Awa.N@exemple.test"}


def test_mon_compte_exige_une_personne_active(chef, client, keycloak, registre):
    for route in personnel.routes:
        for methode in route.methods:
            assert client.request(methode, route.path, json=IDENTITE).status_code == 401
            chemin = route.path.removeprefix("/api/administration")
            chef(methode, chemin, 401, IDENTITE, qui="faux")
    keycloak.comptes[keycloak.awa]["enabled"] = False
    for route in personnel.routes:
        for methode in route.methods:
            chef(methode, route.path.removeprefix("/api/administration"), 403, IDENTITE, qui="awa")
    assert keycloak.appels == registre.journal == []


def test_lire_mon_compte(chef, keycloak):
    fiche = chef("GET", MOI, 200, qui="awa")
    assert (fiche["identifiant"], fiche["roles"]) == ("awa", ["analyste"])
    assert [t["id"] for t in fiche["telephones"]] == ["c1"]
    assert [a["id"] for a in fiche["appareils"]] == ["a1"]
    assert chef("GET", MOI, 200)["identifiant"] == "chef"


def test_modifier_ma_fiche(chef, keycloak, registre):
    chef("PATCH", MOI, 200, IDENTITE, qui="awa")
    entree = registre.journal[0]
    assert (entree["action"], entree["identifiant"], entree["sujet"], entree["appels"]) == (
        "fiche_modifiee", "awa", keycloak.awa, 0,
    )  # fmt: skip
    assert entree["details"] == {
        "nom": "Ndiaye", "nom_avant": "Essai",
        "courriel": "awa.n@exemple.test", "courriel_avant": "awa@exemple.test",
    }  # fmt: skip
    ((methode, chemin, corps),) = keycloak.appels
    assert (methode, chemin) == ("PUT", f"/users/{keycloak.awa}")
    # Une désactivation faite entre la lecture et l'écriture ne doit pas être annulée.
    assert "enabled" not in corps and corps["attributes"] == {"garde": ["oui"]}
    chef("PATCH", MOI, 409, IDENTITE, qui="awa")
    # Un administrateur corrige aussi son nom, sans toucher à ses droits.
    chef("PATCH", MOI, 200, IDENTITE | {"courriel": "chef@exemple.test"})
    assert keycloak.roles[keycloak.chef] == {"administrateur"}


@pytest.mark.parametrize(
    ("champs", "code"),
    [
        ({"roles": ["auditeur"]}, 422),
        ({"identifiant": "chef"}, 422),
        ({"sujet": "autre"}, 422),
        ({"nom": " "}, 422),
        ({"courriel": "sans-arobase"}, 422),
        ({"courriel": "chef@exemple.test"}, 409),
    ],
)
def test_ma_fiche_refusee(chef, keycloak, registre, champs, code):
    chef("PATCH", MOI, code, IDENTITE | champs, qui="awa")
    assert keycloak.appels == registre.journal == []


def test_remplacer_mon_telephone(chef, keycloak, registre):
    chemin = f"{MOI}/remplacement-telephone"
    chef("POST", chemin, 409, qui="awa")
    assert keycloak.appels == registre.journal == [], "le seul téléphone n'est jamais retiré"
    neuf = {"id": "neuf", "type": "otp", "createdDate": int(time.time() * 1000), "userLabel": "A5"}
    keycloak.moyens.append(neuf)
    assert chef("GET", MOI, 200, qui="awa")["telephones"][0]["nom"] == "A5"
    chef("POST", chemin, 200, qui="awa")
    assert [f"{m} {c}" for m, c, _ in keycloak.appels] == [
        f"DELETE /users/{keycloak.awa}/credentials/c1"
    ]
    assert registre.journal[0]["action"] == "telephone_remplace"


@pytest.mark.parametrize("action", ACTIONS)
def test_ni_soi_meme_ni_compte_de_service(chef, keycloak, registre, action):
    chef("POST", f"/comptes/{keycloak.chef}/{action}", 409, MOTIF)
    chef("POST", f"/comptes/{keycloak.service}/{action}", 404, MOTIF)
    chef("POST", f"/comptes/{uuid4()}/{action}", 404, MOTIF)
    chef("PATCH", f"/comptes/{keycloak.chef}", 409, FICHE)
    assert keycloak.appels == registre.journal == []
    assert not any("service" in c["identifiant"] for c in chef("GET", "/comptes", 200))


def test_sans_inscription_pas_d_action(chef, keycloak, registre):
    registre.code = 503
    for action in ACTIONS:
        if action != "reactivation":
            chef("POST", f"/comptes/{keycloak.awa}/{action}", 503, MOTIF)
    chef("POST", "/comptes", 503, FICHE | {"identifiant": "fatou"})
    assert keycloak.appels == []


def test_echec_inscrit(chef, keycloak, registre):
    keycloak.panne = "POST .*/role-mappings"
    chef("POST", "/comptes", 502, FICHE | {"identifiant": "fatou"})
    assert [e["action"] for e in registre.journal] == ["compte_cree", "administration_echouee"]
    assert registre.journal[1]["details"] == {"action": "compte_cree"}


def test_etat(chef, noyau):
    etat = chef("GET", "/etat", 200)
    assert etat["pannes"] == {}
    assert etat["comptes"]["actifs"] == 2 and etat["comptes"]["par_role"]["analyste"] == 1
    assert etat["disques"] == [{"total": 10, "libre": 4, "contenu": ["Originaux", "Résultats"]}]
    assert etat["machine"]["memoire_totale"] > 0
    assert "affaires_par_compte" not in etat["registre"]
    noyau["code"] = 500
    etat = chef("GET", "/etat", 200)
    assert etat["moteurs"] is None and "noyau" in etat["pannes"] and etat["registre"]
