"""Chaque règle se déclenche sur son cas, et se tait sur le cas ordinaire qui lui ressemble."""

import json
from uuid import uuid4

import pytest
from conftest import AFFAIRE, PREUVE

DISQUE, JOURNAUX, RESEAU, WEB = uuid4(), uuid4(), uuid4(), uuid4()
JOUR = "2026-11-18T"
PROFIL = "/Users/awa/Documents"
SID = "S-1-5-21-1-2-3-1105"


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


def test_compte_devenu_administrateur(pistes):
    cree = f"svc_sauve\nPC1\n{SID}\nS-1-5-18"
    ajoute = f"-\n{SID}\nAdministrateurs\nBuiltin\nS-1-5-32-544"
    vues = pistes(
        (
            JOURNAUX, "plaso", evenement("2026-01-02T00:00:00Z", 6005),
            evenement(JOUR + "03:41:17Z", 4720, cree), evenement(JOUR + "03:41:39Z", 4732, ajoute),
        )
    )  # fmt: skip
    assert set(vues) == {"compte_administrateur"}
    assert "« svc_sauve »" in vues["compte_administrateur"]["verifier"]


@pytest.mark.parametrize("debut, groupe, sid", [
    (JOUR + "03:00:00Z", "S-1-5-32-544", SID),
    ("2026-01-02T00:00:00Z", "S-1-5-32-545", SID),
    ("2026-01-02T00:00:00Z", "S-1-5-32-544", SID + "0"),
])  # fmt: skip
def test_compte_ordinaire(pistes, debut, groupe, sid):
    """L'installation de Windows, un groupe ordinaire, puis un autre compte."""
    assert not pistes(
        (
            JOURNAUX, "plaso", evenement(debut, 6005),
            evenement(JOUR + "03:41:17Z", 4720, f"awa\nPC1\n{SID}"),
            evenement(JOUR + "03:41:39Z", 4732, f"-\n{sid}\nGroupe\nBuiltin\n{groupe}"),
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


def tache(heure, commande):
    return "tache_planifiee", JOUR + heure, "creation", {"nom": "\\Entretien", "commande": commande}


def test_programme_installe(pistes):
    vues = pistes(
        (DISQUE, "sleuthkit", change("13:03:41Z", "creation", "ms.exe", "/ProgramData/Outils"),
         tache("13:03:44Z", r"C:\ProgramData\Outils\ms.exe -s"))
    )  # fmt: skip
    assert r"C:\ProgramData\Outils\ms.exe" in vues["programme_installe"]["verifier"]


def test_programmes_ordinaires(pistes):
    google = "/Program Files/Google/Update"
    assert not pistes(
        (
            DISQUE, "sleuthkit",
            change("13:00:00Z", "creation", "GoogleUpdate.exe", google),
            tache("13:00:01Z", r"C:\Program Files\Google\Update\GoogleUpdate.exe /ua"),
            change("13:00:00Z", "creation", "vieux.exe", "/ProgramData/Outils"),
            tache("14:00:00Z", r"C:\ProgramData\Outils\vieux.exe"),
        )
    )  # fmt: skip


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
