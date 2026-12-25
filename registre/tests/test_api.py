import hashlib
import time

import jwt
import pytest
from conftest import RECEPTION, modifier
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from psycopg_pool import ConnectionPool

from forensicx_registre import cles
from forensicx_registre.api import Contexte, api, creer_application
from forensicx_registre.identite import AUDIENCE, Verificateur

EMETTEUR = "https://forensicx.test/realms/forensicx"
CLE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
AUTRE_CLE = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jeton(identifiant="awa", *roles, cle=CLE, algorithme="RS256", **champs):
    maintenant = int(time.time())
    contenu = {
        "iss": EMETTEUR, "aud": AUDIENCE, "sub": f"id-{identifiant}", "typ": "Bearer",
        "iat": maintenant, "exp": maintenant + 60, "preferred_username": identifiant,
        "realm_access": {"roles": list(roles)},
    } | champs  # fmt: skip
    return jwt.encode({c: v for c, v in contenu.items() if v is not None}, cle, algorithme)


@pytest.fixture
def ouvrir(admin, dsn, coffre, dossier_cles, scelles_externes, tmp_path):
    def ouvrir():
        return Contexte(
            pool=ConnectionPool(
                # Une seule connexion : une requête qui en prendrait deux se bloquerait.
                dsn, open=False, min_size=1, max_size=1, timeout=5,
                kwargs={"autocommit": True, "options": "-c role=registre_application"},
            ),
            coffre=coffre,
            verificateur=Verificateur(EMETTEUR, lambda _: CLE.public_key()),
            copies=tmp_path / "copies",
            scelles=scelles_externes,
            cle_scelle=cles.lire_cle_scelle(dossier_cles / "scelle.cle"),
            secret_noyau="secret-de-test",
            secret_administration="secret-administration",
        )  # fmt: skip

    return ouvrir


@pytest.fixture
def client(ouvrir):
    with TestClient(creer_application(ouvrir)) as c:
        yield c


class Compte:
    def __init__(self, client, identifiant, *roles):
        self.client, self.sujet = client, f"id-{identifiant}"
        self.entetes = {"Authorization": f"Bearer {jeton(identifiant, *roles)}"}
        assert self("GET", "/moi", 200)["roles"] == sorted(roles)

    def __call__(self, methode, chemin, code, corps=None, **options):
        options.setdefault("json", corps)
        if "content" in options:
            del options["json"]
        r = self.client.request(methode, f"/api{chemin}", headers=self.entetes, **options)
        assert r.status_code == code, r.text
        return r.json() if r.content else None


@pytest.fixture
def comptes(client):
    return {
        nom: Compte(client, nom, role)
        for nom, role in [
            ("resp", "responsable"),
            ("gard", "gardien"),
            ("anal", "analyste"),
            ("audi", "auditeur"),
            ("autre", "gardien"),
        ]
    }


@pytest.fixture
def dossier(comptes):
    corps = {"reference": "API-1", "intitule": "Essai"}
    affaire = comptes["resp"]("POST", "/affaires", 201, corps)["id"]
    for nom in ("gard", "anal"):
        comptes["resp"]("POST", f"/affaires/{affaire}/membres", 204, {"sujet": f"id-{nom}"})
    return affaire


RENSEIGNEMENTS = RECEPTION | {
    "recue_le": RECEPTION["recue_le"].isoformat(),
    "conserver_jusqu_au": RECEPTION["conserver_jusqu_au"].isoformat(),
}


def deposer(compte, affaire, contenu=b"contenu", code=201, **champs):
    corps = RENSEIGNEMENTS | champs
    reception = compte("POST", f"/affaires/{affaire}/receptions", 201, corps)["id"]
    return compte("PUT", f"/receptions/{reception}/contenu", code, content=contenu)


@pytest.mark.parametrize(
    "mauvais",
    [
        None,
        "nimporte",
        jeton("x", "gardien", cle=AUTRE_CLE),
        jeton("x", "gardien", exp=int(time.time()) - 1),
        jeton("x", "gardien", aud="account"),
        jeton("x", "gardien", iss="https://autre.test"),
        jeton("x", "gardien", typ="ID"),
        jeton("x", "gardien", sub=None),
        jeton("x", "gardien", preferred_username=None),
        jeton("x", "gardien", cle="s" * 40, algorithme="HS256"),
        jeton("x", "gardien", cle=None, algorithme="none"),
    ],
)
def test_jeton_refuse(client, mauvais):
    entetes = {"Authorization": f"Bearer {mauvais}"} if mauvais else {}
    assert client.get("/api/affaires", headers=entetes).status_code == 401


def test_compte_sans_role(client):
    entetes = {"Authorization": f"Bearer {jeton('x', 'offline_access')}"}
    assert client.get("/api/moi", headers=entetes).status_code == 403


def test_toutes_les_routes_exigent_une_connexion(client):
    """Une route ajoutée sans contrôle d'accès fait échouer ce test."""
    libres = {
        (methode, route.path)
        for route in api.routes
        for methode in route.methods - {"HEAD"}
        if client.request(
            methode, route.path.replace("{", "").replace("}", ""), json={}
        ).status_code
        != 401
    }
    assert libres == {("GET", "/api/sante")}


def test_parcours(client, comptes, dossier, tmp_path):
    contenu = b"octets" * 500_000
    sha256 = hashlib.sha256(contenu).hexdigest()
    resultat = deposer(comptes["gard"], dossier, contenu, sha256=sha256)
    assert resultat["avertissement"] is None
    preuve = resultat["id"]
    comptes["gard"]("POST", f"/preuves/{preuve}/verification", 204)
    copie = comptes["anal"]("POST", f"/preuves/{preuve}/copies", 201, {"motif": "analyse"})["id"]
    assert (tmp_path / "copies" / copie / RECEPTION["nom"]).read_bytes() == contenu

    fiche = comptes["anal"]("GET", f"/affaires/{dossier}", 200)
    assert fiche["preuves"][0]["sha256"] == sha256
    assert {m["sujet"] for m in fiche["membres"]} == {"id-resp", "id-gard", "id-anal"}
    comptes["resp"]("POST", f"/affaires/{dossier}/cloture", 400, {"motif": "fin"})
    comptes["anal"]("POST", f"/copies/{copie}/destruction", 204, {"motif": "fini"})
    comptes["resp"]("POST", f"/affaires/{dossier}/cloture", 200, {"motif": "fin"})
    assert comptes["audi"]("POST", "/controle?complet=true", 200) == []
    historique = comptes["audi"]("GET", f"/affaires/{dossier}/historique", 200)
    assert historique[-1]["acteur"] == "resp (id-resp) ; rôles : responsable"
    ajouts = [e["details"]["identifiant"] for e in historique if e["action"] == "membre_ajoute"]
    assert sorted(ajouts) == ["anal", "gard", "resp"]


def test_roles(comptes, dossier):
    preuve = deposer(comptes["gard"], dossier)["id"]
    motif = {"motif": "x"}
    for nom, methode, chemin, corps in [
        ("anal", "POST", f"/affaires/{dossier}/receptions", RENSEIGNEMENTS),
        ("anal", "POST", f"/preuves/{preuve}/verification", None),
        ("gard", "POST", f"/preuves/{preuve}/copies", motif),
        ("gard", "POST", "/affaires", {"reference": "a", "intitule": "b"}),
        ("gard", "POST", f"/affaires/{dossier}/cloture", motif),
        ("anal", "POST", f"/affaires/{dossier}/membres", {"sujet": "id-autre"}),
        ("audi", "POST", f"/preuves/{preuve}/copies", motif),
        ("anal", "POST", "/controle", None),
        ("anal", "GET", "/utilisateurs", None),
    ]:
        comptes[nom](methode, chemin, 403, corps)


def test_non_membre(comptes, dossier):
    """Le bon rôle ne suffit pas : il faut être membre de l'affaire."""
    preuve = deposer(comptes["gard"], dossier)["id"]
    autre = comptes["autre"]
    assert autre("GET", "/affaires", 200) == []
    assert autre("GET", "/activite", 200) == {"preuves": [], "gestes": []}
    autre("GET", f"/affaires/{dossier}", 404)
    autre("GET", f"/affaires/{dossier}/historique", 404)
    autre("POST", f"/affaires/{dossier}/receptions", 404, RENSEIGNEMENTS)
    autre("POST", f"/preuves/{preuve}/verification", 404)


def test_activite(comptes, dossier):
    preuve = deposer(comptes["gard"], dossier)["id"]
    vue = comptes["anal"]("GET", "/activite", 200)
    (p,) = vue["preuves"]
    assert (p["id"], p["affaire_id"]) == (preuve, dossier)
    # Ni l'autorisation, ni l'emplacement dans le coffre, ni les motifs.
    assert set(p) == {"id", "affaire_id", "nom", "nature", "sha256", "taille", "deposee_le"}
    geste = vue["gestes"][0]
    assert geste["action"] == "preuve_deposee" and "motif" not in geste
    assert comptes["audi"]("GET", "/activite", 200) == vue


def test_membre_retire(comptes, dossier):
    corps = RENSEIGNEMENTS
    reception = comptes["gard"]("POST", f"/affaires/{dossier}/receptions", 201, corps)["id"]
    comptes["resp"]("DELETE", f"/affaires/{dossier}/membres/id-gard", 204)
    comptes["gard"]("PUT", f"/receptions/{reception}/contenu", 404, content=b"a")
    comptes["gard"]("GET", f"/affaires/{dossier}", 404)
    comptes["resp"]("DELETE", f"/affaires/{dossier}/membres/id-resp", 400)


def test_reception_refusee(comptes, dossier):
    def refuser(code, **champs):
        corps = RENSEIGNEMENTS | champs
        return comptes["gard"]("POST", f"/affaires/{dossier}/receptions", code, corps)

    refuser(422, lieu="a\0b")
    assert "déjà passée" in refuser(400, conserver_jusqu_au="2020-01-01")["detail"]
    assert "SHA-256" in refuser(400, sha256="abc")["detail"]


def test_reception_a_usage_unique_et_personnelle(comptes, dossier):
    comptes["resp"]("POST", f"/affaires/{dossier}/membres", 204, {"sujet": "id-autre"})
    corps = RENSEIGNEMENTS
    reception = comptes["gard"]("POST", f"/affaires/{dossier}/receptions", 201, corps)["id"]
    comptes["autre"]("PUT", f"/receptions/{reception}/contenu", 404, content=b"a")
    comptes["gard"]("PUT", f"/receptions/{reception}/contenu", 201, content=b"a")
    comptes["gard"]("PUT", f"/receptions/{reception}/contenu", 404, content=b"b")


def test_erreurs_lisibles(comptes, dossier):
    detail = deposer(comptes["gard"], dossier, code=409, sha256="0" * 64)["detail"]
    assert "Incident" in detail
    assert "vide" in deposer(comptes["gard"], dossier, b"", code=400)["detail"]
    chemin = f"/affaires/{dossier}/receptions"
    comptes["gard"]("POST", chemin, 400, RENSEIGNEMENTS | {"nom": "../x"})
    comptes["gard"]("POST", chemin, 422, RENSEIGNEMENTS | {"recue_le": "2026-12-01T09:00"})


def test_scelle_impossible_est_signale(comptes, dossier, scelles_externes):
    scelles_externes.rename(scelles_externes.with_name("debranche"))
    assert "pas scellée" in deposer(comptes["gard"], dossier)["avertissement"]


def test_retour_en_arriere_signale_au_demarrage(ouvrir, client, comptes, dossier, admin):
    def alerte():
        with TestClient(creer_application(ouvrir)) as redemarre:
            return Compte(redemarre, "audi", "auditeur")("GET", "/moi", 200)["alerte"]

    assert alerte() is False
    deposer(comptes["gard"], dossier)
    modifier(
        admin,
        "DELETE FROM registre.entree_journal WHERE sequence ="
        " (SELECT max(sequence) FROM registre.entree_journal)",
    )
    assert alerte() is True


def test_analyse_inscrite_au_journal(client, comptes, dossier):
    preuve = deposer(comptes["gard"], dossier)["id"]
    copie = comptes["anal"]("POST", f"/preuves/{preuve}/copies", 201, {"motif": "x"})["id"]
    analyse = "0b8f7d1e-3b57-4c0e-9d5a-0f6f5a3f2c11"
    corps = {
        "analyse_id": analyse,
        "outil": "volatility",
        "motif": "Processus suspects",
        "objet": "/Temp/outil.exe",
    }
    chemin = f"/copies/{copie}/analyses"
    comptes["gard"]("POST", chemin, 403, corps)

    entree = comptes["anal"]("POST", chemin, 201, corps)
    assert entree["fichier"] == f"{copie}/{RECEPTION['nom']}"
    assert entree["sha256"] == hashlib.sha256(b"contenu").hexdigest()
    comptes["anal"]("POST", chemin, 400, corps)

    annulation = f"/analyses/{analyse}/annulation"
    comptes["gard"]("POST", annulation, 403, {"motif": "x"})
    comptes["anal"]("POST", annulation.replace("0b8f", "ffff"), 404, {"motif": "x"})
    for _ in range(2):
        comptes["anal"]("POST", annulation, 204, {"motif": "Mauvais fichier"})

    fin = {"etat": "terminee", "version": "2.28.2", "sha256_manifeste": "a" * 64}
    interne = f"/interne/analyses/{analyse}/fin"
    assert client.post(interne, json=fin).status_code == 401
    entetes = {"X-Forensicx-Secret": "secret-de-test"}
    for _ in range(2):
        assert client.post(interne, json=fin, headers=entetes).status_code == 204
    inconnue = interne.replace("0b8f", "ffff")
    assert client.post(inconnue, json=fin, headers=entetes).status_code == 400

    historique = comptes["anal"]("GET", f"/affaires/{dossier}/historique", 200)
    demandes = [e["motif"] for e in historique if e["action"] == "annulation_demandee"]
    assert demandes == ["Mauvais fichier"]
    (demande,) = [e for e in historique if e["action"] == "analyse_demandee"]
    assert demande["details"]["objet"] == "/Temp/outil.exe"
    comptes["anal"]("POST", annulation, 400, {"motif": "trop tard"})
    fins = [e for e in historique if e["action"] == "analyse_finie"]
    assert len(fins) == 1 and fins[0]["details"]["sha256_manifeste"] == "a" * 64

    comptes["anal"]("POST", f"/copies/{copie}/destruction", 204, {"motif": "fini"})
    comptes["anal"]("POST", chemin, 400, corps | {"analyse_id": preuve})
    assert comptes["gard"]("POST", "/controle", 200) == []
    comptes["resp"]("DELETE", f"/affaires/{dossier}/membres/id-anal", 204)
    comptes["anal"]("POST", chemin, 404, corps)


def test_export_inscrit_au_journal(comptes, dossier):
    chemin, corps = f"/affaires/{dossier}/exports", {"motif": "Remise au juge", "sha256": "a" * 64}
    comptes["gard"]("POST", chemin, 403, corps)
    comptes["audi"]("POST", chemin, 403, corps)
    comptes["anal"]("POST", chemin, 422, corps | {"sha256": "court"})
    assert comptes["anal"]("POST", chemin, 201, corps) == {"avertissement": None}
    comptes["resp"]("POST", f"/affaires/{dossier}/cloture", 200, {"motif": "fin"})
    comptes["resp"]("POST", chemin, 201, corps)
    historique = comptes["anal"]("GET", f"/affaires/{dossier}/historique", 200)
    exports = [e for e in historique if e["action"] == "affaire_exportee"]
    assert len(exports) == 2 and exports[0]["details"] == {"sha256": "a" * 64}
    comptes["resp"]("DELETE", f"/affaires/{dossier}/membres/id-anal", 204)
    comptes["anal"]("POST", chemin, 404, corps)


def test_avis_sur_un_lien(comptes, dossier):
    chemin = f"/affaires/{dossier}/liens"
    corps = {"genre": "adresse", "valeur": "203.0.113.9", "sha256": "a" * 64,
             "decision": "confirme", "motif": "Même connexion"}  # fmt: skip
    comptes["gard"]("POST", chemin, 403, corps)
    comptes["anal"]("POST", chemin, 422, corps | {"decision": "peut-être"})
    comptes["anal"]("POST", chemin, 422, corps | {"valeur": "a\0"})
    comptes["anal"]("POST", chemin, 204, corps)
    comptes["anal"]("POST", chemin, 204, corps | {"decision": "rejete", "motif": "Erreur"})
    historique = comptes["anal"]("GET", f"/affaires/{dossier}/historique", 200)
    avis = [e for e in historique if e["action"].startswith("lien_")]
    assert sorted(e["action"] for e in avis) == ["lien_confirme", "lien_rejete"]
    assert avis[0]["details"] == {
        "genre": "adresse", "valeur": "203.0.113.9", "sha256": "a" * 64,
    }  # fmt: skip
    comptes["resp"]("POST", f"/affaires/{dossier}/cloture", 200, {"motif": "fin"})
    comptes["anal"]("POST", chemin, 400, corps)
    comptes["resp"]("DELETE", f"/affaires/{dossier}/membres/id-anal", 204)
    comptes["anal"]("POST", chemin, 404, corps)


def test_phrases_et_rapport(client, comptes, dossier):
    analyser(client, comptes, deposer(comptes["gard"], dossier)["id"])
    chemin, phrase = f"/affaires/{dossier}/phrases", "5c0f2a3e-0b7a-4a57-8f0c-0d8f6a3e1b22"
    cite = {"analyse_id": "0b8f7d1e-3b57-4c0e-9d5a-0f6f5a3f2c11", "numero": 3}
    corps = {"phrase_id": phrase, "nature": "fait", "texte": "Un programme a été lancé.",
             "constats": [cite], "sha256": "a" * 64}  # fmt: skip
    comptes["gard"]("POST", chemin, 403, corps)
    comptes["anal"]("POST", chemin, 422, corps | {"constats": []})
    comptes["anal"]("POST", chemin, 422, corps | {"nature": "rumeur"})
    comptes["anal"]("POST", chemin, 400, corps | {"constats": [cite | {"analyse_id": phrase}]})
    comptes["anal"]("POST", chemin, 204, corps)
    comptes["anal"]("POST", f"{chemin}/{phrase}/retrait", 204, {"motif": "Imprécis"})
    comptes["anal"]("POST", f"{chemin}/{phrase}/retrait", 400, {"motif": "Encore"})
    comptes["anal"]("POST", f"{chemin}/{dossier}/retrait", 400, {"motif": "Inconnue"})

    rapport = {"motif": "Relu", "sha256": "b" * 64}
    comptes["anal"]("POST", f"/affaires/{dossier}/rapports", 403, rapport)
    assert comptes["resp"]("POST", f"/affaires/{dossier}/rapports", 201, rapport) == {
        "avertissement": None
    }
    historique = comptes["anal"]("GET", f"/affaires/{dossier}/historique", 200)
    par_action = {e["action"]: e for e in historique}
    ajout = par_action["phrase_ajoutee"]
    assert ajout["motif"] == "Un programme a été lancé."
    assert ajout["details"] == {
        "phrase_id": phrase, "nature": "fait", "sha256": "a" * 64,
        "constats": "0b8f7d1e-3b57-4c0e-9d5a-0f6f5a3f2c11/3",
    }  # fmt: skip
    assert par_action["phrase_retiree"]["details"] == {"phrase_id": phrase}
    assert par_action["rapport_valide"]["details"] == {"sha256": "b" * 64}
    comptes["resp"]("DELETE", f"/affaires/{dossier}/membres/id-anal", 204)
    comptes["anal"]("POST", chemin, 404, corps)


def analyser(client, comptes, preuve, analyse="0b8f7d1e-3b57-4c0e-9d5a-0f6f5a3f2c11"):
    copie = comptes["anal"]("POST", f"/preuves/{preuve}/copies", 201, {"motif": "x"})["id"]
    corps = {"analyse_id": analyse, "outil": "sleuthkit", "motif": "Lister"}
    comptes["anal"]("POST", f"/copies/{copie}/analyses", 201, corps)
    return analyse


def finir(client, analyse):
    fin = {"etat": "terminee", "version": "4.15.0", "sha256_manifeste": "a" * 64}
    entetes = {"X-Forensicx-Secret": "secret-de-test"}
    r = client.post(f"/interne/analyses/{analyse}/fin", json=fin, headers=entetes)
    assert r.status_code == 204


def extraire(client, compte, analyse, code, contenu=b"journaux", secret="secret-de-test", **champs):
    r = client.put(
        f"/interne/analyses/{analyse}/extrait",
        params={"nature": "Journaux Windows", "motif": "Suite",
                "sha256": hashlib.sha256(b"journaux").hexdigest()} | champs,
        headers=compte.entetes | {"X-Forensicx-Secret": secret}, content=contenu,
    )  # fmt: skip
    assert r.status_code == code, r.text
    return r.json()


def test_extrait_relie_a_sa_preuve_d_origine(client, comptes, dossier):
    origine = deposer(comptes["gard"], dossier)["id"]
    analyse = analyser(client, comptes, origine)
    assert "pas de résultat" in extraire(client, comptes["anal"], analyse, 400)["detail"]
    finir(client, analyse)
    extraire(client, comptes["anal"], analyse, 401, secret="faux")
    extraire(client, comptes["gard"], analyse, 403)
    extraire(client, comptes["anal"], analyse.replace("0b8f", "ffff"), 404)
    extraire(client, comptes["anal"], analyse, 409, contenu=b"autre!!!")

    extrait = extraire(client, comptes["anal"], analyse, 201)["id"]
    assert "déjà déposé" in extraire(client, comptes["anal"], analyse, 400)["detail"]
    fiche = comptes["anal"]("GET", f"/affaires/{dossier}", 200)
    source, derivee = fiche["preuves"]
    assert source["origine_id"] is None and derivee["id"] == extrait
    assert derivee["origine_id"] == origine and derivee["nom"] == "extrait-poste-01.zip"
    extraire(client, comptes["anal"], analyse, 422, prefixe="../x")
    assert derivee["methode"] == "Extraction par sleuthkit 4.15.0"
    assert derivee["autorisation"] == source["autorisation"]
    journal = comptes["anal"]("GET", f"/affaires/{dossier}/historique", 200)
    (depot,) = [e for e in journal if e["preuve_id"] == extrait]
    assert depot["details"]["origine_sha256"] == source["sha256"]
    assert depot["details"]["analyse_id"] == analyse
    assert comptes["gard"]("POST", "/controle?complet=true", 200) == []


def test_horloge_declaree(client, comptes, dossier):
    preuve = deposer(comptes["gard"], dossier)["id"]
    analyse = analyser(client, comptes, preuve)
    finir(client, analyse)
    extrait = extraire(client, comptes["anal"], analyse, 201)["id"]
    chemin, corps = f"/preuves/{preuve}/horloge", {"avance_s": 3600, "motif": "Comparée au réseau"}

    def avances():
        fiche = comptes["anal"]("GET", f"/affaires/{dossier}", 200)
        return [p["avance_s"] for p in fiche["preuves"]]

    comptes["gard"]("POST", chemin, 403, corps)
    comptes["anal"]("POST", chemin, 422, corps | {"motif": " "})
    comptes["anal"]("POST", chemin, 400, corps | {"avance_s": 10**12})
    assert avances() == [0, 0]
    assert comptes["anal"]("POST", chemin, 200, corps) == {"avertissement": None}
    assert avances() == [3600, 3600]
    comptes["anal"]("POST", chemin, 400, corps)
    comptes["anal"]("POST", chemin.replace(preuve, extrait), 400, corps)
    comptes["anal"]("POST", chemin, 200, corps | {"avance_s": -60})
    assert avances() == [-60, -60]
    journal = comptes["anal"]("GET", f"/affaires/{dossier}/historique", 200)
    declarees = [e["details"] for e in journal if e["action"] == "horloge_declaree"]
    assert declarees == [
        {"avance_s": 3600, "avance_precedente_s": 0},
        {"avance_s": -60, "avance_precedente_s": 3600},
    ]
    comptes["resp"]("DELETE", f"/affaires/{dossier}/membres/id-anal", 204)
    comptes["anal"]("POST", chemin, 404, corps)


def ouvrir_affaire(comptes, code=201, **corps):
    return comptes["resp"]("POST", "/affaires", code, {"intitule": "Essai"} | corps)


def test_affaire_d_essai(comptes, dossier):
    ouvrir_affaire(comptes, 400, reference="2026-014", essai=True)
    # Une affaire ordinaire ne peut pas passer pour un essai, ni l'inverse.
    for reference in ("ESSAI-1", "essai-1"):
        assert "réservé" in ouvrir_affaire(comptes, 400, reference=reference)["detail"]
    essai = ouvrir_affaire(comptes, reference="ESSAI-1", essai=True)["id"]
    assert comptes["resp"]("GET", f"/affaires/{essai}", 200)["essai"] is True
    # L'IA se choisit à l'ouverture, avec sa trace. Refusée, elle n'ouvre pas l'affaire à moitié.
    historique = comptes["resp"]("GET", f"/affaires/{essai}/historique", 200)
    assert "assistant_autorise" not in {e["action"] for e in historique}
    ouvrir_affaire(comptes, 400, reference="2026-015", ia=True)
    assert len(comptes["resp"]("GET", "/affaires", 200)) == 2
    avec = ouvrir_affaire(comptes, reference="ESSAI-2", essai=True, ia=True)["id"]
    historique = comptes["resp"]("GET", f"/affaires/{avec}/historique", 200)
    assert "assistant_autorise" in {e["action"] for e in historique}
    assert comptes["resp"]("GET", f"/affaires/{dossier}", 200)["essai"] is False
    refus = comptes["resp"]("POST", f"/affaires/{dossier}/assistant", 400, {
        "motif": "Vraie affaire", "autorise": True,
    })  # fmt: skip
    assert "essais" in refus["detail"]


def test_assistant(client, comptes):
    dossier = ouvrir_affaire(comptes, reference="ESSAI-1", essai=True)["id"]
    for nom in ("gard", "anal"):
        comptes["resp"]("POST", f"/affaires/{dossier}/membres", 204, {"sujet": f"id-{nom}"})
    chemin = f"/affaires/{dossier}/assistant"
    decision = {"motif": "Affaire d'essai", "autorise": True}
    envoi = {"envoi_id": "5c0f2a3e-0b7a-4a57-8f0c-0d8f6a3e1b22", "sha256": "a" * 64,
             "modele": "gemini-3.8-flash", "constats": 2}  # fmt: skip
    # Sans autorisation, rien ne s'inscrit, donc rien ne part.
    comptes["anal"]("POST", f"{chemin}/envois", 400, envoi)
    comptes["resp"]("POST", chemin, 400, decision | {"autorise": False})
    comptes["anal"]("POST", chemin, 403, decision)
    comptes["resp"]("POST", chemin, 422, {"autorise": True})
    comptes["resp"]("POST", chemin, 204, decision)
    comptes["resp"]("POST", chemin, 400, decision)
    comptes["gard"]("POST", f"{chemin}/envois", 403, envoi)
    comptes["anal"]("POST", f"{chemin}/envois", 422, envoi | {"sha256": "x"})
    comptes["anal"]("POST", f"{chemin}/envois", 204, envoi)
    comptes["resp"]("POST", chemin, 204, {"motif": "Fini", "autorise": False})
    comptes["anal"]("POST", f"{chemin}/envois", 400, envoi)
    historique = comptes["anal"]("GET", f"/affaires/{dossier}/historique", 200)
    entrees = [e for e in historique if e["action"].startswith("assistant_")]
    assert sorted(e["action"] for e in entrees) == [
        "assistant_autorise", "assistant_envoi", "assistant_retire",
    ]  # fmt: skip
    (trace,) = [e for e in entrees if e["action"] == "assistant_envoi"]
    assert trace["details"] == envoi
