"""Une attaque fictive vue par une mémoire, un disque, ses journaux et une capture réseau."""

import io
import json
import zipfile
from uuid import uuid4

import pytest
from conftest import AFFAIRE, PREUVE

from forensicx_noyau import export, liens
from forensicx_noyau.elements import relever

RESEAU, DISQUE, JOURNAUX = uuid4(), uuid4(), uuid4()
PIRATE, SERVEUR = "203.0.113.9", "8.8.4.4"


def lus(type_, **donnees):
    return {cle: sorted(appuis) for cle, appuis in relever(type_, donnees).elements.items()}


def test_adresses():
    for vide in ("127.0.0.1", "0.0.0.0", "*", "", None, "224.0.0.251", "10.0.0.255", "fe80::1%4",
                 "::1", "6.1.7601.17514", "255.255.255.255"):  # fmt: skip
        assert lus("flux", origine=vide) == {}
    assert lus("flux", origine="::ffff:8.8.4.4") == {("adresse", "8.8.4.4"): ["internet"]}
    assert lus("flux", origine="10.0.0.5") == {("adresse", "10.0.0.5"): []}


def test_une_connexion_se_reconnait_dans_les_deux_sens():
    memoire = lus("connexion", processus="a.exe", adresse_locale="10.0.0.5", port_local=50000,
                  adresse_distante=SERVEUR, port_distant=443)  # fmt: skip
    reseau = lus("flux", origine=SERVEUR, port_origine=443, destination="10.0.0.5",
                 port_destination=50000)  # fmt: skip
    commune = ("connexion", "10.0.0.5 port 50000 et 8.8.4.4 port 443")
    assert commune in memoire and commune in reseau
    assert memoire["programme", "a.exe"] == ["internet"]


def test_programmes():
    chemin = r'"C:\Users\Awa\AppData\Local\Temp\mal veillant.exe" -x http://pirate.example/b.ps1'
    assert lus("service_windows", commande=chemin) == {
        ("programme", "mal veillant.exe"): ["demarrage", "dossier_inhabituel"],
        ("programme", "b.ps1"): ["demarrage"], ("domaine", "pirate.example"): ["demarrage"],
    }  # fmt: skip
    # Le dossier d'un programme ne rejaillit pas sur celui d'à côté.
    deux = lus("evenement", valeurs="C:\\Windows\\System32\\cmd.exe\nC:\\Users\\Public\\x.exe")
    assert deux == {
        ("programme", "cmd.exe"): [], ("programme", "x.exe"): ["dossier_inhabituel"],
    }  # fmt: skip
    assert lus("processus", nom="svchost.exe") == {("programme", "svchost.exe"): []}
    assert lus("processus", nom="coreupdater.ex") == {("programme_coupe", "coreupdater.ex"): []}
    entier = lus("processus", nom="coreupdater.ex", ligne_de_commande="coreupdater.exe -k")
    assert entier == {("programme", "coreupdater.exe"): []}
    assert lus("saisie_windows", valeur=r"\\10.0.0.9\c$\outil.exe") == {
        ("programme", "outil.exe"): [], ("adresse", "10.0.0.9"): [],
    }  # fmt: skip


def test_fichiers_du_disque():
    d = {"nature": "fichier", "efface": True, "chemin": "/Windows/Temp/x.exe:Zone.Identifier"}
    assert lus("fichier_disque", **d) == {("programme", "x.exe"): ["dossier_inhabituel", "efface"]}
    assert lus("fichier_disque", nature="dossier", chemin="/Users/a.zip") == {}
    d = {"nature": "fichier", "sha256": "ab" * 32}
    empreinte = ("empreinte", "sha256 " + "ab" * 32)
    assert lus("fichier_disque", chemin="/Windows/a.exe", **d)[empreinte] == []
    assert lus("fichier_disque", chemin="/Users/a.exe", **d)[empreinte] == ["dossier_inhabituel"]
    assert lus("fichier_disque", nature="fichier", chemin="/Users/a.docx") == {}


def test_comptes_et_empreintes():
    details = (
        "SubjectUserName : SRV01$\nTargetUserName : Awa\nIpAddress : 203.0.113.9\n"
        "Hashes : MD5=D41D8CD98F00B204E9800998ECF8427E,SHA1=" + "AB12" * 10
    )
    assert lus("alerte", gravite="high", ordinateur="srv01.exemple.sn", details=details) == {
        ("machine", "SRV01"): ["alerte"], ("compte", "awa"): ["alerte"],
        ("adresse", PIRATE): ["alerte"], ("empreinte", "sha1 " + "ab12" * 10): ["alerte"],
    }  # fmt: skip
    assert lus("machine", adresse="10.0.0.5", nom="PC1", comptes="awa, pc1$ et 3 autres") == {
        ("adresse", "10.0.0.5"): [], ("machine", "PC1"): ["identifiee"], ("compte", "awa"): [],
    }  # fmt: skip


@pytest.mark.parametrize("texte", ["\\" * 40_000, "C:\\a" * 10_000, "a.exe " * 7000, "\0\ud800"])
def test_textes_hostiles(texte):
    relever("evenement", {"valeurs": texte})
    relever("alerte", {"details": f"CommandLine : {texte}"})
    relever("echange_web", {"adresse": texte, "hote": texte, "statut": 200})
    relever("visite_web", {"adresse": "http://[" + texte})


@pytest.fixture
def affaire(client, suivi, contexte, registre):
    """Rend une fonction qui ajoute une analyse finie et relevée."""
    registre.autres_preuves = [
        {"id": str(RESEAU), "nom": "reseau.pcap"}, {"id": str(DISQUE), "nom": "disque.dd"},
        {"id": str(JOURNAUX), "nom": "extrait.zip", "origine_id": str(DISQUE)},
    ]  # fmt: skip

    def _ajouter(preuve, outil, *constats):
        analyse = uuid4()
        with contexte.pool.connection() as conn:
            conn.execute(
                "INSERT INTO noyau.analyse (id, affaire_id, preuve_id, copie_id, outil, fichier,"
                " sha256, motif, etat, finie_le, fin_inscrite_le)"
                " VALUES (%s,%s,%s,%s,%s,'f','s','m','terminee',now(),now())",
                (analyse, AFFAIRE, preuve, uuid4(), outil),
            )
            for n, (type_, date, donnees) in enumerate(constats, 1):
                conn.execute(
                    "INSERT INTO noyau.constat VALUES (%s,%s,%s,%s,'x','[]',%s)",
                    (analyse, n, type_, date, json.dumps(donnees)),
                )
        suivi.avancer()
        return analyse

    return _ajouter


@pytest.fixture
def attaque(affaire):
    jour = "2020-09-19T0"
    connexion = {
        "origine": "10.0.0.5", "port_origine": 50000, "destination": SERVEUR,
        "port_destination": 443,
    }  # fmt: skip
    affaire(PREUVE, "volatility",
        ("processus", jour + "3:56:00Z", {"nom": "coreupdater.ex", "pid": 9}),
        ("processus", "2020-09-01T00:00:00Z", {"nom": "svchost.exe", "pid": 4}),
        ("connexion", jour + "3:56:10Z", {"processus": "coreupdater.ex", "pid": 9,
            "adresse_locale": "10.0.0.5", "port_local": 50000, "adresse_distante": SERVEUR,
            "port_distant": 443}))  # fmt: skip
    affaire(RESEAU, "zeek",
        ("flux", jour + "3:56:10Z", connexion),
        ("echange_web", jour + "2:24:00Z", {"origine": "10.0.0.5", "destination": PIRATE,
            "hote": PIRATE, "adresse": "/coreupdater.exe", "statut": 200}))  # fmt: skip
    affaire(DISQUE, "sleuthkit",
        ("fichier_disque", jour + "2:24:12Z",
            {"nature": "fichier", "chemin": "/Windows/System32/coreupdater.exe"}),
        ("fichier_disque", "2013-08-22T00:00:00Z",
            {"nature": "fichier", "chemin": "/Windows/System32/svchost.exe"}))  # fmt: skip


def lister(client, **filtres):
    r = client.get("/api/liens", params={"affaire": str(AFFAIRE)} | filtres)
    assert r.status_code == 200, r.text
    return r.json()


def donner(client, lien, decision, code=204, **champs):
    corps = {"affaire_id": str(AFFAIRE), "motif": "vu", "decision": decision}
    corps |= {c: lien[c] for c in ("genre", "valeur", "sha256")} | champs
    r = client.post("/api/liens/avis", json=corps)
    assert r.status_code == code, r.text


def test_liens_de_l_attaque(client, attaque):
    vue = lister(client)
    assert vue["a_relever"] == 0
    programme, adresse = (
        next(x for x in vue["liens"] if x["genre"] == genre) for genre in ("programme", "adresse")
    )
    # Le nom coupé par Windows est complété par celui du disque et du réseau.
    assert programme["valeur"] == "coreupdater.exe"
    assert {s["outil"] for s in programme["sources"]} == {"volatility", "zeek", "sleuthkit"}
    assert programme["appuis"] == ["internet", "telechargement"]
    assert [c["code"] for c in programme["contraires"]] == ["nom_seul", "nom_coupe"]
    assert (adresse["valeur"], adresse["appuis"]) == (SERVEUR, ["internet", "meme_connexion"])
    assert vue["liens"][0] == programme and "numeros" not in programme["sources"][0]

    # svchost.exe est commun, mais rien ne le rend digne d'attention.
    assert "svchost.exe" not in {x["valeur"] for x in vue["liens"]}
    commun = next(x for x in lister(client, tous=True)["liens"] if x["valeur"] == "svchost.exe")
    assert commun["contraires"][0] == {"code": "eloignees", "jours": 2567}

    r = client.get("/api/liens/constats", params={
        "affaire": str(AFFAIRE), "genre": "programme", "valeur": "coreupdater.exe"})  # fmt: skip
    assert [c["type"] for c in r.json()] == [
        "fichier_disque", "processus", "connexion", "echange_web",
    ]  # fmt: skip


def test_deux_outils_sur_une_preuve_ne_se_confirment_pas(client, affaire):
    alerte = {"gravite": "high", "origine": SERVEUR}
    affaire(RESEAU, "zeek", ("flux", None, {"origine": SERVEUR}))
    affaire(RESEAU, "suricata", ("alerte", None, alerte))
    assert lister(client, tous=True)["liens"] == []


def test_preuves_du_meme_disque_ou_sans_date(client, affaire):
    commande = {"commande": r"C:\Users\Public\x.exe"}
    affaire(DISQUE, "sleuthkit", ("service_windows", None, commande))
    affaire(JOURNAUX, "plaso", ("evenement", None, {"valeurs": commande["commande"]}))
    assert lister(client)["liens"] == []
    (lien,) = lister(client, tous=True)["liens"]
    assert [c["code"] for c in lien["contraires"]] == ["sans_date", "meme_origine", "nom_seul"]


def test_joindre_un_site_connu_est_banal(client, affaire):
    externe = {"adresse": SERVEUR, "noms": "exemple.test"}
    affaire(PREUVE, "volatility", ("connexion", None, {"adresse_distante": SERVEUR}))
    affaire(RESEAU, "zeek", ("adresse_externe", None, externe))
    assert lister(client)["liens"] == []
    (lien,) = lister(client, tous=True)["liens"]
    assert lien["appuis"] == ["internet"]
    assert [c["code"] for c in lien["contraires"]] == ["sans_date", "nommee"]
    # Jointe de façon inhabituelle, ou sans nom dans la capture, elle compte.
    affaire(RESEAU, "zeek", ("adresse_externe", None, externe | {"inhabituel": "port 4444"}))
    assert len(lister(client)["liens"]) == 1


def test_une_alerte_seule_ne_relie_pas_des_faits_eloignes(client, affaire, registre):
    alerte = {"gravite": "high", "details": r"ImagePath : C:\Windows\System32\dns.exe"}
    affaire(DISQUE, "hayabusa", ("alerte", "2020-09-17T12:00:00Z", alerte))
    affaire(PREUVE, "volatility", ("processus", "2020-09-19T12:00:00Z", {"nom": "dns.exe"}))
    assert lister(client)["liens"] == [] and lister(client)["communs"] == 1
    # L'horloge déclarée compte aussi.
    registre.avance = 2 * 86400
    assert [x["valeur"] for x in lister(client)["liens"]] == ["dns.exe"]


def test_visiteurs_d_un_serveur_web(client, affaire):
    """Un visiteur ordinaire commun à deux preuves n'est pas un lien, même venu d'Internet."""
    requete = {"origine": SERVEUR, "adresse": "/", "indices": None}
    affaire(DISQUE, "web", ("requete_web", "2020-09-19T12:00:00Z", requete))
    affaire(PREUVE, "web", ("requete_web", "2020-09-19T13:00:00Z", requete))
    assert lister(client)["liens"] == [] and lister(client)["communs"] == 1
    requete |= {"adresse": "/?id=1 union select 1", "indices": "injection SQL"}
    affaire(PREUVE, "web", ("requete_web", "2020-09-19T13:00:00Z", requete))
    (lien,) = lister(client)["liens"]
    assert (lien["valeur"], lien["appuis"]) == (SERVEUR, ["attaque_web"])
    # Les robots sondent tous les serveurs : loin dans le temps, ce n'est plus un lien.
    affaire(PREUVE, "web", ("requete_web", "2020-09-29T13:00:00Z", requete))
    assert lister(client)["liens"] == []


def test_programme_examine(client, affaire):
    fiche = {"fichier": "rançon.exe", "sha256": "ab" * 32}
    affaire(PREUVE, "programme",
        ("programme_examine", None, fiche),
        ("texte_programme", None, {"nature": "adresse web", "texte": "https://exemple.test/a"}),
        ("texte_programme", None, {"nature": "adresse IP", "texte": "10.9.8.7:4444"}))  # fmt: skip
    copie = {"nature": "fichier", "chemin": "/Windows/x.exe", "sha256": "ab" * 32}
    affaire(DISQUE, "sleuthkit", ("fichier_disque", None, copie))
    affaire(RESEAU, "zeek", ("nom_demande", None, {"nom": "exemple.test"}),
        ("flux", None, {"destination": "10.9.8.7"}))  # fmt: skip
    liens = {(x["genre"], x["valeur"]) for x in lister(client)["liens"]}
    # Un site cité en clair ne suffit pas : tous les programmes en citent.
    assert liens == {("empreinte", "sha256 " + "ab" * 32), ("adresse", "10.9.8.7")}
    cache = {"nature": "déchiffré par le programme", "texte": "https://exemple.test/a"}
    affaire(PREUVE, "programme", ("texte_programme", None, cache))
    assert ("domaine", "exemple.test") in {
        (x["genre"], x["valeur"]) for x in lister(client)["liens"]
    }


def test_un_document_sorti_de_l_ordinateur(client, affaire):
    sha = {"sha256": "ab" * 32}
    livre = {"fichier": "/Users/Public/Pictures/Koala.jpg", "contenu": "image JPEG"}
    affaire(DISQUE, "documents", ("document", None, livre | sha))
    affaire(PREUVE, "documents", ("document", None, livre | sha))
    assert lister(client)["liens"] == []
    secret = {"fichier": "/RM#1/budget.jpg", "contenu": "classeur Excel"}
    affaire(PREUVE, "documents", ("document", None, secret | sha | {"extension_trompeuse": True}))
    (lien,) = lister(client)["liens"]
    assert (lien["genre"], lien["appuis"]) == ("empreinte", ["deguise", "document"])
    # Le même contenu sous deux noms : le lien les montre, et la recherche les trouve.
    assert sorted(lien["noms"]) == ["Koala.jpg", "budget.jpg"]
    assert lister(client, recherche="BUDGET")["total"] == 1


def test_courriels():
    lu = lus("courriel", de="Awa <awa@exemple.test>", a="x@y.test; Fatou <fatou@y.test>",
             adresse_ip=SERVEUR, liens="https://partage.test/a.zip",
             pieces="b.zip\nphoto.jpg")  # fmt: skip
    assert set(lu) == {
        ("compte", "awa"), ("compte", "x"), ("compte", "fatou"), ("adresse", SERVEUR),
        ("domaine", "partage.test"), ("programme", "a.zip"), ("programme", "b.zip"),
    }  # fmt: skip
    ouvert = lus("fichier_ouvert", cible=r"\\10.0.0.9\partage\a.zip", utilisateur="Awa")
    assert set(ouvert) == {("adresse", "10.0.0.9"), ("programme", "a.zip"), ("compte", "awa")}


def test_programmes_de_windows_identiques(client, affaire):
    """Deux ordinateurs ont le même calc.exe : ce n'est pas un lien."""
    calc = {"nature": "fichier", "chemin": "/Windows/System32/calc.exe", "sha256": "ab" * 32}
    affaire(DISQUE, "sleuthkit", ("fichier_disque", None, calc))
    affaire(PREUVE, "sleuthkit", ("fichier_disque", None, calc))
    assert lister(client)["liens"] == [] and lister(client)["communs"] == 2
    recu = {"genre": "application/x-dosexec", "sha256": "ab" * 32}
    affaire(RESEAU, "zeek", ("fichier", None, recu))
    (lien,) = lister(client)["liens"]
    assert (lien["genre"], lien["appuis"]) == ("empreinte", ["telechargement"])


def test_l_horloge_declaree_compte(client, affaire, registre):
    affaire(PREUVE, "volatility", ("connexion", "2020-09-21T12:00:00Z",
        {"processus": "a.exe", "adresse_distante": SERVEUR}))  # fmt: skip
    affaire(RESEAU, "zeek", ("flux", "2020-09-19T12:00:00Z", {"destination": SERVEUR}))
    (lien,) = lister(client)["liens"]
    assert lien["contraires"] == [{"code": "eloignees", "jours": 2}]
    registre.avance = 2 * 86400
    (lien,) = lister(client)["liens"]
    assert lien["contraires"] == []
    assert lien["sources"][0]["premiere"] == lien["sources"][1]["premiere"]


def test_avis_et_chronologie_de_l_incident(client, attaque, affaire, registre):
    programme = next(x for x in lister(client)["liens"] if x["genre"] == "programme")
    chemin = f"/api/chronologie?affaire={AFFAIRE}"
    assert client.get(chemin).json()["total"] == 7
    assert client.get(f"{chemin}&incident=true").json()["total"] == 0
    donner(client, programme, "confirme", 409, sha256="0" * 64)
    donner(client, programme, "confirme", 404, valeur="autre.exe")
    donner(client, programme, "peut-être", 422)
    assert registre.avis == []

    donner(client, programme, "confirme")
    vue = lister(client, avis="confirme")
    assert vue["confirmes"] == 1 and vue["liens"][0]["avis"]["change"] is False
    incident = client.get(f"{chemin}&incident=true").json()
    assert [c["type"] for c in incident["constats"]] == [
        "echange_web", "fichier_disque", "processus", "connexion",
    ]  # fmt: skip

    # La même analyse refaite ne change rien ; un constat de plus, si.
    affaire(DISQUE, "sleuthkit", ("fichier_disque", "2020-09-19T02:24:12Z",
        {"nature": "fichier", "chemin": "/Windows/System32/coreupdater.exe"}))  # fmt: skip
    assert lister(client, avis="confirme")["liens"][0]["avis"]["change"] is False
    affaire(JOURNAUX, "plaso", ("evenement", None, {"valeurs": "C:\\Windows\\coreupdater.exe"}))
    assert lister(client, avis="confirme")["liens"][0]["avis"]["change"] is True

    programme = next(x for x in lister(client)["liens"] if x["genre"] == "programme")
    donner(client, programme, "rejete")
    assert client.get(f"{chemin}&incident=true").json()["total"] == 0
    assert lister(client, avis="rejete")["total"] == 1


def test_relecture_apres_une_mise_a_jour(client, attaque, suivi, contexte):
    avant = lister(client, tous=True)["liens"]
    with contexte.pool.connection() as conn:
        conn.execute("UPDATE noyau.analyse SET elements_version = 0")
    assert lister(client)["a_relever"] == 3
    for _ in range(3):
        suivi.avancer()
    assert lister(client, tous=True)["liens"] == avant and lister(client)["a_relever"] == 0


def test_beaucoup_de_constats(client, affaire):
    flux = [("flux", None, {"origine": SERVEUR, "destination": f"10.0.{n}.1"}) for n in range(200)]
    analyse = affaire(PREUVE, "volatility", *flux)
    affaire(RESEAU, "zeek", ("flux", None, {"origine": SERVEUR}))
    (lien,) = lister(client)["liens"]
    source = next(s for s in lien["sources"] if s["analyse_id"] == str(analyse))
    assert source["nombre"] == 200 and liens.CONSTATS_PAR_SOURCE == 500
    r = client.get("/api/liens/constats", params={
        "affaire": str(AFFAIRE), "genre": "adresse", "valeur": SERVEUR})  # fmt: skip
    assert len(r.json()) == 51


def test_les_liens_sont_dans_l_export(client, attaque, contexte):
    affaire = {"id": str(AFFAIRE), "reference": "r", "intitule": "i", "preuves": []}
    with contexte.pool.connection() as conn, io.BytesIO() as archive:
        export.ecrire(archive, conn, contexte.analyses, affaire, [])
        lus = json.loads(zipfile.ZipFile(archive).read("liens.json"))
    assert {x["valeur"] for x in lus} == {"coreupdater.exe", SERVEUR, "10.0.0.5"}
    assert {s["outil"]: s["numeros"] for s in lus[0]["sources"]}["zeek"] == [2]
