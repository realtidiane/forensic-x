import pytest
from test_api import Compte, client, comptes, deposer, dossier, jeton, ouvrir  # noqa: F401

SERVICE = "/interne/administration"


@pytest.fixture
def interne(client):  # noqa: F811
    def _appeler(methode, chemin, code, corps=None, *, qui=("chef", "administrateur"), secret=None):
        entetes = {
            "Authorization": f"Bearer {jeton(*qui)}",
            "X-Forensicx-Secret": secret or "secret-administration",
        }
        r = client.request(methode, SERVICE + chemin, headers=entetes, json=corps)
        assert r.status_code == code, r.text
        return r.json()

    return _appeler


def action(nom="compte_cree", identifiant="awa", sujet=None, **details):
    return {
        "action": nom, "identifiant": identifiant, "sujet": sujet, "motif": "arrivée",
        "details": details,
    }  # fmt: skip


def test_administrateur_sans_acces_aux_affaires(client, comptes, dossier):  # noqa: F811
    """Même avec d'autres rôles donnés par erreur, et même en connaissant l'affaire."""
    preuve = deposer(comptes["gard"], dossier)["id"]
    entetes = {
        "Authorization": "Bearer "
        + jeton("chef", "administrateur", "auditeur", "responsable", "gardien", "analyste")
    }
    assert client.get("/api/moi", headers=entetes).json()["roles"] == ["administrateur"]
    for methode, chemin, corps in [
        ("GET", "/affaires", None),
        ("GET", f"/affaires/{dossier}", None),
        ("GET", f"/affaires/{dossier}/historique", None),
        ("GET", "/utilisateurs", None),
        ("POST", "/affaires", {"reference": "a", "intitule": "b"}),
        ("POST", f"/affaires/{dossier}/membres", {"sujet": "id-chef"}),
        ("POST", f"/affaires/{dossier}/exports", {"motif": "x", "sha256": "a" * 64}),
        ("POST", f"/preuves/{preuve}/copies", {"motif": "x"}),
        ("POST", "/controle", None),
    ]:
        r = client.request(methode, f"/api{chemin}", headers=entetes, json=corps)
        assert r.status_code == 403, (chemin, r.text)
    # Un responsable ne peut pas non plus l'ajouter : son compte n'est pas proposé.
    assert "chef" not in {u["identifiant"] for u in comptes["resp"]("GET", "/utilisateurs", 200)}
    comptes["resp"]("POST", f"/affaires/{dossier}/membres", 400, {"sujet": "id-chef"})


def test_journal_reserve_au_service(interne, comptes):  # noqa: F811
    interne("POST", "/journal", 401, action(), secret="secret-de-test")
    interne("POST", "/journal", 403, action(), qui=("resp", "responsable"))
    interne("GET", "/etat", 401, secret="faux")
    interne("GET", "/etat", 403, qui=("audi", "auditeur"))
    interne("POST", "/journal", 422, action("affaire_cloturee"))
    assert comptes["audi"]("GET", "/journal-des-comptes", 200) == []


def test_journal_des_comptes(client, interne, comptes):  # noqa: F811
    assert interne("POST", "/journal", 201, action(roles="analyste"))["avertissement"] is None
    interne("POST", "/journal", 201, action("compte_desactive", "moussa", "id-moussa"))
    entrees = comptes["audi"]("GET", "/journal-des-comptes", 200)
    assert [e["action"] for e in entrees] == ["compte_desactive", "compte_cree"]
    assert entrees[0]["acteur"] == "chef (id-chef) ; rôles : administrateur"
    assert entrees[1]["details"] == {"identifiant": "awa", "sujet": None, "roles": "analyste"}
    suite = comptes["audi"]("GET", f"/journal-des-comptes?avant={entrees[0]['sequence']}", 200)
    assert suite == entrees[1:]
    assert comptes["audi"]("GET", "/journal-des-comptes?identifiant=awa", 200) == entrees[1:]
    comptes["anal"]("GET", "/journal-des-comptes", 403)
    # La chaîne et les scellés restent justes.
    assert comptes["audi"]("POST", "/controle", 200) == []


def test_avis(interne, comptes):  # noqa: F811
    interne("POST", "/journal", 201, action("compte_reinitialise", "anal", "id-anal"))
    interne("POST", "/journal", 201, action("compte_cree", "nouvel", roles="auditeur"))
    interne("POST", "/journal", 201, action("compte_cree", "autre2", roles="gardien"))
    interne(
        "POST", "/journal", 201,
        action("compte_modifie", "deja", "id-deja", roles="auditeur, gardien",
               roles_avant="auditeur"),
    )  # fmt: skip

    def vus(nom):
        avis = comptes[nom]("GET", "/moi/avis", 200)
        return [(a["action"], a["details"]["identifiant"]) for a in avis]

    assert vus("anal") == [("compte_reinitialise", "anal")]
    assert vus("gard") == []
    assert vus("resp") == vus("audi") == [("compte_cree", "nouvel")]


def test_action_sur_son_propre_compte(interne, comptes):  # noqa: F811
    """Fiche, téléphone, appareils : rien d'autre, ni pour personne d'autre."""
    anal = ("anal", "analyste")
    interne("POST", "/journal", 201, action("appareils_oublies", "anal", "id-anal"), qui=anal)
    echec = action("administration_echouee", "anal", "id-anal", action="appareils_oublies")
    interne("POST", "/journal", 201, echec, qui=anal)
    interne(
        "POST", "/journal", 201,
        action("fiche_modifiee", "anal", "id-anal", prenom="Ba", prenom_avant="Sy"), qui=anal,
    )  # fmt: skip
    interne("POST", "/journal", 201, action("telephone_remplace", "anal", "id-anal"), qui=anal)
    for refusee in (
        action("fiche_modifiee", "gard", "id-gard", prenom="Ba"),
        action("compte_modifie", "anal", "id-anal", roles="auditeur"),
        action("appareils_oublies", "gard", "id-gard"),
        action("appareils_oublies", "gard", "id-anal"),
        action("appareils_oublies", "anal"),
        action("compte_reactive", "anal", "id-anal"),
        action("compte_reactive", "anal", "id-anal", action="appareils_oublies"),
        action("administration_echouee", "anal", "id-anal", action="compte_reactive"),
    ):
        interne("POST", "/journal", 403, refusee, qui=anal)
    interne("POST", "/journal", 401, echec, qui=anal, secret="faux")
    entrees = comptes["audi"]("GET", "/journal-des-comptes", 200)
    assert [e["action"] for e in entrees] == [
        "telephone_remplace", "fiche_modifiee", "administration_echouee", "appareils_oublies",
    ]  # fmt: skip
    assert entrees[1]["details"]["prenom_avant"] == "Sy"
    # L'avis annonce ce que d'autres ont fait au compte.
    assert comptes["anal"]("GET", "/moi/avis", 200) == []


def test_etat_sans_nom_d_affaire(interne, comptes, dossier):  # noqa: F811
    deposer(comptes["gard"], dossier, b"douze octets")
    etat = interne("GET", "/etat", 200)
    assert (etat["ouvertes"], etat["cloturees"], etat["preuves"]) == (1, 0, 1)
    assert etat["octets"] == 12 and etat["alerte"] is False
    assert etat["affaires_par_compte"] == {"id-resp": 1, "id-gard": 1, "id-anal": 1}
    assert len(etat["activite"]) == 14 and etat["activite"][-1]["nombre"] == etat["entrees"]
    assert all(d["total"] for d in etat["disques"] if d["nom"] != "Copies de travail")
    assert "API-1" not in str(etat) and "Essai" not in str(etat)
