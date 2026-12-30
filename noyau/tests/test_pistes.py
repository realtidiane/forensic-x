"""Chaque règle se déclenche sur son cas, et se tait sur le cas ordinaire qui lui ressemble."""

import json
from uuid import uuid4

import pytest
from conftest import AFFAIRE, PREUVE

DISQUE, JOURNAUX, RESEAU, WEB = uuid4(), uuid4(), uuid4(), uuid4()
JOUR = "2026-11-18T"
PROFIL = "/Users/awa/Documents"


@pytest.fixture
def pistes(client, suivi, contexte, registre):
    """Rend une fonction : des constats par preuve et outil, puis les pistes par règle."""
    registre.autres_preuves = [
        {"id": str(DISQUE), "nom": "disque.dd"}, {"id": str(WEB), "nom": "acces.log"},
        {"id": str(RESEAU), "nom": "reseau.pcap"},
        {"id": str(JOURNAUX), "nom": "extrait.zip", "origine_id": str(DISQUE)},
    ]  # fmt: skip

    def _lire(*analyses):
        for preuve, outil, *constats in analyses:
            analyse = uuid4()
            with contexte.pool.connection() as conn:
                conn.execute(
                    "INSERT INTO noyau.analyse (id, affaire_id, preuve_id, copie_id, outil,"
                    " fichier, sha256, motif, etat, finie_le, fin_inscrite_le)"
                    " VALUES (%s,%s,%s,%s,%s,'f','s','m','terminee',now(),now())",
                    (analyse, AFFAIRE, preuve, uuid4(), outil),
                )
                for n, (type_, date, type_date, donnees) in enumerate(constats, 1):
                    conn.execute(
                        "INSERT INTO noyau.constat VALUES (%s,%s,%s,%s,%s,'[]',%s)",
                        (analyse, n, type_, date, type_date, json.dumps(donnees)),
                    )
            suivi.avancer()
        r = client.get("/api/pistes", params={"affaire": str(AFFAIRE)})
        assert r.status_code == 200, r.text
        assert all(p["constats"] for p in r.json())
        return {p["code"]: p for p in r.json()}

    return _lire


def change(heure, action, nom, dossier=PROFIL, entree="9-1", **suite):
    d = {"nom": nom, "dossier": dossier, "entree": entree, "nature": "fichier"} | suite
    return "changement_fichier", JOUR + heure, action, d


def evenement(quand, numero, valeurs="", source="Microsoft-Windows-Security-Auditing"):
    d = {"evenement": numero, "source": source, "valeurs": valeurs, "ordinateur": "PC1"}
    return "evenement", quand, "ecriture", d


def usb(heure):
    return "peripherique_usb", JOUR + heure, "connexion", {"nom": "Clé"}


def test_une_archive_effacee_et_un_support(pistes):
    vues = pistes(
        (
            DISQUE, "sleuthkit",
            change("21:31:00Z", "renommage", "clients.7z", ancien_nom="clients.7z.tmp"),
            # La corbeille change le nom avant d'effacer.
            change("21:52:00Z", "effacement", "$RX1.7z", "/$Recycle.Bin/S-1"), usb("21:36:00Z"),
        )
    )  # fmt: skip
    assert set(vues) == {"archive_effacee", "support_apres_archive"}
    archive = vues["archive_effacee"]
    assert "clients.7z" in archive["verifier"]
    assert "18/11/2026 à 21:31:00 UTC" in archive["raison"] and "21:52:00" in archive["raison"]
    assert [c["numero"] for c in archive["constats"]] == [1, 2]


def test_archives_ordinaires(pistes):
    temp = "/Users/awa/AppData/Local/Temp"
    assert not pistes(
        (
            DISQUE, "sleuthkit",
            change("08:00:00Z", "creation", "maj.zip", temp, "1-1"),
            change("08:01:00Z", "effacement", "maj.zip", temp, "1-1"),
            change("09:00:00Z", "renommage", "recu.zip", entree="2-1", ancien_nom="x.crdownload"),
            change("09:01:00Z", "effacement", "recu.zip", entree="2-1"),
            change("10:00:00Z", "creation", "photos.zip", entree="3-1"),
            change("10:01:00Z", "effacement", "autre.zip", entree="4-1"),
            usb("09:30:00Z"), usb("11:01:00Z"),
        )
    )  # fmt: skip


def test_journal_vide(pistes):
    vues = pistes(
        (
            JOURNAUX, "plaso",
            evenement(JOUR + "04:00:00Z", 1102, "awa", "Microsoft-Windows-Eventlog"),
            evenement(JOUR + "04:00:02Z", 104, "awa", "Microsoft-Windows-Eventlog"),
            evenement(JOUR + "05:00:00Z", 104, "", "Autre logiciel"),
        )
    )  # fmt: skip
    assert "2 fois" in vues["journal_vide"]["raison"]


def requete(heure, adresse, indices, statut=200):
    d = {"origine": "203.0.113.58", "adresse": adresse, "statut": statut, "indices": indices}
    return "requete_web", JOUR + heure, "requete", d


def test_script_depose(pistes):
    fichier = {"chemin": "/inetpub/wwwroot/envois/image.php", "nature": "fichier"}
    commande = "commande du système"
    vues = pistes(
        (DISQUE, "sleuthkit", ("fichier_disque", JOUR + "03:12:05Z", "creation", fichier)),
        (WEB, "web", requete("03:12:31Z", "/envois/image.php?cmd=whoami", commande)),
    )
    assert "preuves différentes" in vues["script_depose"]["raison"]


def test_scripts_ordinaires(pistes):
    fichiers = [
        ("fichier_disque", JOUR + "03:12:05Z", "creation", d) for d in (
            {"chemin": "/www/a.php"}, {"chemin": "/www/b.php"},
            {"chemin": "/www/c.php", "heure_locale": True},
        )
    ]  # fmt: skip
    assert not pistes(
        (DISQUE, "sleuthkit", *fichiers),
        (WEB, "web", requete("04:00:00Z", "/a.php?id=1", "injection SQL"),
         requete("04:00:00Z", "/b.php?cmd=x", "commande du système", 404),
         requete("04:00:00Z", "/c.php?cmd=x", "commande du système"),
         requete("03:00:00Z", "/b.php?cmd=x", "commande du système")),
    )  # fmt: skip


@pytest.mark.parametrize("machines, attendue", [
    ("10.0.0.5, 10.0.0.6", True), ("10.0.0.5", False), ("10.0.0.5, 10.0.0.6 et 12 autres", False),
])  # fmt: skip
def test_autres_machines(pistes, machines, attendue):
    vues = pistes(
        (PREUVE, "volatility", ("connexion", JOUR + "10:00:00Z", "creation", {
            "processus": "ms.exe", "pid": 9, "adresse_locale": "10.0.0.5", "port_local": 50000,
            "adresse_distante": "8.8.4.4", "port_distant": 8443})),
        (RESEAU, "zeek", ("adresse_externe", None, None, {
            "adresse": "8.8.4.4", "machines": machines, "inhabituel": True})),
    )  # fmt: skip
    assert ("autres_machines" in vues) == attendue


def test_documents_deguises_courriels_effaces_et_stockage_en_ligne(pistes):
    def document(nom, contenu, sha, trompeuse=True):
        d = {"fichier": nom, "contenu": contenu, "sha256": sha, "extension_trompeuse": trompeuse}
        return "document", None, None, d

    courriel = {"sujet": "x", "recupere": True}
    en_ligne = {"service": "Google Drive", "compte": "awa@exemple.test", "action": "connexion"}
    lues = pistes(
        (DISQUE, "documents",
         document("/a.jpg", "classeur Excel", "1"), document("/b/a.jpg", "classeur Excel", "1"),
         document("/c.doc", "document Word", "2", None), document("/d.log", "base SQLite", "3"),
         ("courriel", None, None, courriel),
         ("courriel", None, None, courriel | {"recupere": None}),
         ("fichier_en_ligne", JOUR + "10:00Z", "activite", en_ligne)),
    )  # fmt: skip
    assert set(lues) == {"documents_deguises", "courriels_effaces", "compte_en_ligne"}
    assert lues["documents_deguises"]["raison"].startswith("Un document porte")
    assert "awa@exemple.test" in lues["compte_en_ligne"]["verifier"]
    assert pistes((PREUVE, "documents", document("/c.doc", "document Word", "2", None)))


def test_une_seule_piste_pour_les_faux_noms_de_plusieurs_supports(pistes):
    def document(nom, sha):
        d = {"fichier": nom, "contenu": "document Word", "sha256": sha, "extension_trompeuse": True}
        return "document", None, None, d

    piste = pistes(
        (DISQUE, "documents", *(document(f"/{n}.jpg", str(n)) for n in range(8))),
        (WEB, "documents", document("/copie.png", "1"), document("/autre.png", "9")),
    )["documents_deguises"]
    assert piste["raison"].startswith("9 documents différents portent")
    assert "8 dans « disque.dd »" in piste["raison"] and "2 dans « acces.log »" in piste["raison"]
    # Les six constats cités viennent des deux preuves.
    assert len(piste["constats"]) == 6 and len({c["analyse_id"] for c in piste["constats"]}) == 2


@pytest.mark.parametrize("avant", [16, 0, None])
def test_support_formate(pistes, avant):
    d = {"nom": "CLE", "systeme": "FAT32", "heure_locale": True, "effaces_avant_formatage": avant}
    lues = pistes((DISQUE, "sleuthkit", ("partition", JOUR + "17:02:36Z", "formatage", d)))
    assert set(lues) == ({"support_formate"} if avant else set())
    if avant:
        raison = lues["support_formate"]["raison"]
        assert "« disque.dd »" in raison and "(16)" in raison
        assert "17:02:36, à l'heure de l'ordinateur" in raison


def test_adresse_trompeuse(pistes):
    def courriel(de, a):
        return "courriel", JOUR + "10:00Z", "envoi", {"sujet": "x", "de": de, "a": a}

    vraie, fausse = "Chef <chef@m.test>", "chef@m.test <autre@ailleurs.test>"
    lues = pistes(
        (
            DISQUE,
            "documents",
            courriel(fausse, "awa@m.test"),
            courriel("awa@m.test", fausse),
            courriel(vraie, "awa@m.test <AWA@m.test>"),
        )
    )
    assert set(lues) == {"adresse_trompeuse"}
    assert lues["adresse_trompeuse"]["raison"].startswith("2 courriel(s) affichent")
    assert "autre@ailleurs.test" in lues["adresse_trompeuse"]["raison"]
