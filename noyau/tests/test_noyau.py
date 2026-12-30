import csv
import hashlib
import io
import json
import os
import zipfile
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from conftest import AFFAIRE, COPIE, PREUVE, SHA, constat, ecrire_resultat


def fiche(client):
    r = client.get("/api/analyses", params={"affaire": str(AFFAIRE)})
    assert r.status_code == 200, r.text
    return r.json()[0]


def lire(client, analyse, **filtres):
    r = client.get(f"/api/analyses/{analyse}/constats", params={"type": "processus"} | filtres)
    assert r.status_code == 200, r.text
    return r.json()


def test_parcours(client, suivi, analyses, analyse, repondre, registre):
    suivi.avancer()
    demande = analyses / "volatility" / "demandes" / f"{analyse}.json"
    assert json.loads(demande.read_text()) == {
        "version": 1, "fichier": f"{COPIE}/m.raw", "sha256": SHA,
    }  # fmt: skip
    assert fiche(client)["etat"] == "en_attente"

    dossier = repondre(constat(), constat("connexion"), constat(nom="svchost.exe"))
    (dossier / "etat.json").write_text('{"etat": "en_cours", "message": ""}')
    suivi.avancer()
    assert fiche(client)["etat"] == "en_cours"

    repondre(constat(), constat("connexion"), constat(nom="svchost.exe"))
    suivi.avancer()
    vue = fiche(client)
    assert (vue["etat"], vue["version"]) == ("terminee", "2.28.2")
    assert vue["constats"] == {"processus": 2, "connexion": 1}
    sha256 = hashlib.sha256((dossier / "manifeste.json").read_bytes()).hexdigest()
    assert vue["sha256_manifeste"] == sha256
    assert not demande.exists()

    suivi.avancer()
    fin = {"etat": "terminee", "version": "2.28.2", "sha256_manifeste": sha256}
    assert registre.fins == [(analyse, fin)]


def test_acces(client, analyse, repondre, suivi):
    repondre(constat())
    suivi.avancer()
    corps = {"copie_id": str(COPIE), "outil": "volatility", "motif": "x"}
    for methode, chemin, options in [
        ("GET", f"/api/analyses?affaire={AFFAIRE}", {}),
        ("GET", f"/api/analyses/{analyse}/constats?type=processus", {}),
        ("GET", f"/api/analyses/{analyse}/alertes", {}),
        ("GET", f"/api/chronologie?affaire={AFFAIRE}", {}),
        ("GET", f"/api/liens?affaire={AFFAIRE}", {}),
        ("GET", f"/api/liens/constats?affaire={AFFAIRE}&genre=adresse&valeur=1.1.1.1", {}),
        ("POST", "/api/analyses", {"json": corps}),
        ("POST", f"/api/analyses/{analyse}/annulation", {"json": {"motif": "x"}}),
        ("POST", "/api/exports", {"json": {"affaire_id": str(AFFAIRE), "motif": "x"}}),
    ]:
        for jeton, code in (("Bearer moussa", 404), ("", 401)):
            r = client.request(methode, chemin, headers={"Authorization": jeton}, **options)
            assert r.status_code == code, chemin


def test_double_demande(client, analyse, registre):
    corps = {"copie_id": str(COPIE), "outil": "volatility", "motif": "x"}
    assert client.post("/api/analyses", json=corps).status_code == 409
    assert len(registre.demandes) == 1


def test_une_analyse_a_la_fois(client, suivi, analyses, analyse, repondre):
    corps = {"copie_id": str(COPIE), "outil": "hayabusa", "motif": "x"}
    seconde = client.post("/api/analyses", json=corps).json()["id"]
    demande = analyses / "hayabusa" / "demandes" / f"{seconde}.json"
    suivi.avancer()
    assert not demande.exists()
    repondre(constat("alerte"))
    suivi.avancer()
    suivi.avancer()
    assert demande.exists()


def test_moteur_arrete(client, suivi, analyses, analyse, repondre):
    """Sa demande ne bloque pas les autres moteurs, et revient ensuite."""
    corps = {"copie_id": str(COPIE), "outil": "hayabusa", "motif": "x"}
    seconde = client.post("/api/analyses", json=corps).json()["id"]
    premiere = analyses / "volatility" / "demandes" / f"{analyse}.json"
    autre = analyses / "hayabusa" / "demandes" / f"{seconde}.json"
    suivi.avancer()
    os.utime(premiere, (0, 0))
    suivi.avancer()
    assert not premiere.exists() and not autre.exists()
    suivi.avancer()
    assert autre.exists() and not premiere.exists()
    vues = {a["id"]: a for a in client.get(f"/api/analyses?affaire={AFFAIRE}").json()}
    assert vues[analyse]["etat"] == "en_attente" and "arrêté" in vues[analyse]["message"]

    os.utime(autre, (0, 0))
    suivi.avancer()
    suivi.avancer()
    assert premiere.exists() and not autre.exists()
    repondre(constat())
    suivi.avancer()
    vues = {a["id"]: a for a in client.get(f"/api/analyses?affaire={AFFAIRE}").json()}
    assert (vues[analyse]["etat"], vues[analyse]["message"]) == ("terminee", "")


def annuler(client, analyse, code=204):
    r = client.post(f"/api/analyses/{analyse}/annulation", json={"motif": "mauvais fichier"})
    assert r.status_code == code, r.text


def test_annuler_pendant_l_analyse(client, suivi, analyses, analyse, repondre, registre):
    corps = {"copie_id": str(COPIE), "outil": "hayabusa", "motif": "x"}
    seconde = client.post("/api/analyses", json=corps).json()["id"]
    suivi.avancer()
    dossier = repondre(etat="en_cours")
    suivi.avancer()
    annuler(client, analyse)
    annuler(client, analyse, 409)
    suivi.avancer()
    # Le moteur est prévenu, et les autres attendent qu'il s'arrête.
    signal = analyses / "volatility" / "demandes" / f"{analyse}.annulation"
    assert signal.exists() and not signal.with_suffix(".json").exists()
    assert not list((analyses / "hayabusa" / "demandes").iterdir())
    assert registre.annulations == ["mauvais fichier"] and registre.fins == []

    # Un résultat arrivé juste avant l'arrêt n'est pas importé.
    repondre(constat())
    suivi.avancer()
    assert dossier.exists() and not signal.exists()
    vue = next(a for a in client.get(f"/api/analyses?affaire={AFFAIRE}").json()
               if a["id"] == analyse)  # fmt: skip
    assert vue["etat"] == "annulee" and vue["constats"] is None
    fin = {"etat": "annulee", "version": "", "sha256_manifeste": None}
    assert registre.fins == [(analyse, fin)]
    assert (analyses / "hayabusa" / "demandes" / f"{seconde}.json").exists()
    annuler(client, analyse, 409)


def test_annuler_avant_l_envoi(client, suivi, analyses, analyse):
    annuler(client, analyse)
    suivi.avancer()
    assert fiche(client)["etat"] == "annulee"
    assert not list((analyses / "volatility" / "demandes").iterdir())


def test_annuler_quand_le_moteur_est_arrete(client, contexte, suivi, analyse, repondre):
    suivi.avancer()
    repondre(etat="en_cours")
    suivi.avancer()
    annuler(client, analyse)
    suivi.avancer()
    assert fiche(client)["etat"] == "en_cours"
    with contexte.pool.connection() as conn:
        conn.execute("UPDATE noyau.analyse SET annulee_le = now() - interval '1 minute'")
    suivi.avancer()
    assert fiche(client)["etat"] == "annulee"


def test_caractere_nul(client):
    corps = {"copie_id": str(uuid4()), "outil": "hayabusa", "motif": "a\0b"}
    assert client.post("/api/analyses", json=corps).status_code == 422


def test_registre_arrete(client, suivi, analyse, repondre, registre):
    registre.panne = True
    assert client.get(f"/api/analyses?affaire={AFFAIRE}").status_code == 503
    repondre(constat())
    suivi.avancer()
    assert registre.fins == []
    registre.panne = False
    suivi.avancer()
    assert len(registre.fins) == 1


def test_recherche_et_pages(client, suivi, analyse, repondre):
    repondre(*(constat(pid=i, nom=f"p{i}%.exe") for i in range(250)))
    suivi.avancer()
    assert lire(client, analyse)["total"] == 250
    assert len(lire(client, analyse, page=1)["constats"]) == 50
    assert lire(client, analyse, recherche="P24%")["total"] == 1
    assert lire(client, analyse, recherche="nom")["total"] == 0


def test_resume_des_alertes(client, suivi, analyse, repondre):
    def alerte(regle, gravite, heure=9, **lieu):
        date = f"2025-03-06T{heure:02}:00:00+00:00"
        return constat("alerte", regle=regle, gravite=gravite, **lieu) | {"date": date}

    repondre(
        alerte("Vol de mots de passe", "critical", ordinateur="PC1"),
        alerte("Service", "high", 11, ordinateur="PC1"),
        alerte("Service", "high", 8, ordinateur="PC2"),
        alerte("Service", "low", ordinateur="PC2"),
        alerte("Injection SQL", "high", origine="192.0.2.1"),
        alerte("Sans machine", "low"),
        constat(),
    )
    suivi.avancer()

    def resumer(**filtres):
        r = client.get(f"/api/analyses/{analyse}/alertes", params=filtres)
        assert r.status_code == 200, r.text
        return r.json()

    vue = resumer()
    assert [(g["gravite"], g["nombre"]) for g in vue["gravites"]] == [
        ("critical", 1), ("high", 3), ("low", 2),
    ]  # fmt: skip
    machines = {m["machine"]: m["nombre"] for m in vue["machines"]}
    assert machines == {"PC1": 2, "PC2": 2, "192.0.2.1": 1, "": 1}
    assert vue["regles"][1] == {
        "regle": "Service", "gravite": "high", "nombre": 2, "machines": 2,
        "premiere": "2025-03-06T08:00:00Z", "derniere": "2025-03-06T11:00:00Z",
    }  # fmt: skip
    # Chaque alerte est dans une règle et une seule, et la liste filtrée a le même nombre.
    assert sum(r["nombre"] for r in vue["regles"]) == 6
    for r in vue["regles"]:
        filtres = {"type": "alerte", "regle": r["regle"], "gravite": r["gravite"]}
        assert lire(client, analyse, **filtres)["total"] == r["nombre"]

    pc2 = resumer(machine="PC2")
    assert [(r["regle"], r["gravite"]) for r in pc2["regles"]] == [
        ("Service", "high"), ("Service", "low"),
    ]  # fmt: skip
    assert pc2["gravites"] == vue["gravites"]
    assert resumer(gravite="critical", machine="PC2")["regles"] == []
    assert lire(client, analyse, type="alerte", machine="")["total"] == 1
    assert [r["regle"] for r in resumer(recherche="injection")["regles"]] == ["Injection SQL"]


def test_recherche_caracteres_speciaux(client, suivi, analyse, repondre):
    repondre(constat(nom='C:\\Été "x"\n\x01fin'), constat(nom="autre"))
    suivi.avancer()
    for texte in ("c:\\été", '"X"', "\n\x01FIN"):
        assert lire(client, analyse, recherche=texte)["total"] == 1, texte


def test_chronologie(client, suivi, analyse, repondre, analyses):
    def chronologie(**filtres):
        r = client.get("/api/chronologie", params={"affaire": str(AFFAIRE)} | filtres)
        assert r.status_code == 200, r.text
        return r.json()

    assert chronologie()["total"] == 0
    a, b, c = (
        constat(nom=n) | {"date": f"2025-03-06T{h:02}:00:00+00:00"}
        for n, h in (("a", 10), ("b", 9), ("c", 11))
    )
    repondre(a, b, c, constat(nom="sans date") | {"date": None})
    suivi.avancer()
    vue = chronologie()
    assert [x["donnees"]["nom"] for x in vue["constats"]] == ["b", "a", "c"]
    assert vue["premier"] == "2025-03-06T09:00:00Z" and vue["constats"][0]["outil"] == "volatility"
    dix, onze = "2025-03-06T10:00:00Z", "2025-03-06T11:00:00Z"
    assert chronologie(debut=dix, fin=onze)["total"] == 1
    assert chronologie(recherche="C")["total"] == 1
    assert chronologie(outil="plaso")["total"] == 0

    # Une analyse refaite remplace la précédente : les événements ne sont pas doublés.
    corps = {"copie_id": str(COPIE), "outil": "volatility", "motif": "encore"}
    seconde = client.post("/api/analyses", json=corps).json()["id"]
    (analyses / "volatility" / "resultats" / analyse).rename(
        analyses / "volatility" / "resultats" / seconde
    )
    suivi.avancer()
    vue = chronologie()
    assert vue["total"] == 3 and vue["constats"][0]["analyse_id"] == seconde


def test_densite(client, suivi, analyse, repondre, registre):
    def densite(**filtres):
        r = client.get(
            "/api/chronologie/densite",
            params={"affaire": str(AFFAIRE), "tranches": 10} | filtres,
        )
        assert r.status_code == 200, r.text
        return r.json()

    assert densite() == {"total": 0, "hors": 0, "debut": None, "fin": None, "sources": []}
    grave = constat(type="alerte", gravite="high") | {"date": "2025-03-06T10:09:59+00:00"}
    repondre(
        *[constat() | {"date": f"2025-03-06T10:0{n % 10}:00+00:00"} for n in range(200)],
        grave,
        constat() | {"date": "1601-01-01T00:00:00+00:00"},
        constat() | {"date": "9999-12-31T23:00:00+00:00"},
        constat() | {"date": None},
    )
    suivi.avancer()
    vue = densite()
    # Les deux dates aberrantes sont comptées à part, jamais oubliées.
    assert vue["total"] == 203 and vue["hors"] == 2 and vue["debut"].startswith("2025-03-06T09:59")
    (source,) = vue["sources"]
    assert source["outil"] == "volatility" and len(source["nombres"]) == 10
    assert sum(source["nombres"]) == 201 and sum(source["graves"]) == 1
    entiere = densite(tout=True)
    assert entiere["hors"] == 0 and entiere["debut"].startswith("1601")
    choisie = densite(debut="2025-03-06T10:00:00Z", fin="2025-03-06T10:05:00Z")
    assert choisie["total"] == 100 and choisie["hors"] == 0
    assert choisie["sources"][0]["nombres"][::2] == [20] * 5
    seule = densite(recherche="high")
    assert seule["total"] == 1 and sum(seule["sources"][0]["nombres"]) == 1
    registre.avance = 3600
    assert densite()["debut"].startswith("2025-03-06T08:59")
    anonyme = client.get(
        f"/api/chronologie/densite?affaire={AFFAIRE}", headers={"Authorization": "Bearer x"}
    )
    assert anonyme.status_code == 404


def test_activite(client, contexte, suivi, analyses, analyse, repondre):
    vue = client.get("/api/analyses/activite").json()
    assert vue["affaires"][0]["en_cours"] == 1 and vue["recentes"][0]["id"] == analyse
    alertes = [constat(type="alerte", gravite=g) for g in ("critical", "high", "high")]
    repondre(constat(), *alertes)
    suivi.avancer()
    (a,) = client.get("/api/analyses/activite").json()["affaires"]
    assert (a["analyses"], a["en_cours"], a["echouees"], a["constats"]) == (1, 0, 0, 4)
    assert a["alertes"] == {"critical": 1, "high": 2}
    # Volatility ne cherche pas d'alerte : « aucune » ne se dit qu'après Hayabusa ou Suricata.
    assert a["cherchees"] == 0
    for outil, attendu in (("hayabusa", 1), ("volatility", 0)):
        with contexte.pool.connection() as conn:
            conn.execute("UPDATE noyau.analyse SET outil = %s WHERE id = %s", (outil, analyse))
        (a,) = client.get("/api/analyses/activite").json()["affaires"]
        assert a["cherchees"] == attendu
    # Refaite et ratée : la dernière demande compte seule.
    corps = {"copie_id": str(COPIE), "outil": "volatility", "motif": "encore"}
    seconde = client.post("/api/analyses", json=corps).json()["id"]
    dossier = analyses / "volatility" / "resultats" / seconde
    dossier.mkdir()
    (dossier / "etat.json").write_text('{"etat": "echouee", "message": "Illisible"}')
    suivi.avancer()
    vue = client.get("/api/analyses/activite").json()
    (a,) = vue["affaires"]
    assert (a["analyses"], a["echouees"], a["alertes"]) == (1, 1, {})
    assert [x["id"] for x in vue["recentes"]] == [seconde, analyse]
    refus = client.get("/api/analyses/activite", headers={"Authorization": "Bearer x"})
    assert refus.status_code == 404


def test_place_libre(client):
    assert client.get("/api/analyses/place").json()["libre"] > 0
    refus = client.get("/api/analyses/place", headers={"Authorization": "Bearer inconnu"})
    assert refus.status_code == 404


def test_operations(client, suivi, analyses, analyse, repondre):
    chemin = "/api/analyses/operations"
    (o,) = client.get(chemin).json()["operations"]
    assert (o["id"], o["debut"], o["fin"]) == (analyse, None, None)
    dossier = analyses / "volatility" / "resultats" / analyse
    dossier.mkdir()
    (dossier / "etat.json").write_text('{"etat": "en_cours"}')
    suivi.avancer()
    vue = client.get(chemin).json()
    (o,) = vue["operations"]
    assert o["debut"] >= o["demandee_le"] and o["fin"] is None
    vies = {m["outil"]: m["vie"] for m in vue["moteurs"]}
    assert vies["volatility"] == "occupe" and vies["zeek"] == "muet"
    # Les dates du moteur ne comptent que si elles tiennent entre la demande et la fin.
    debut = datetime.now(UTC)
    repondre(debut=debut.isoformat(), fin=debut.isoformat())
    suivi.avancer()
    (o,) = client.get(chemin).json()["operations"]
    assert datetime.fromisoformat(o["debut"]) == debut
    for faux in ({"debut": "1999-01-01T00:00:00Z", "fin": "2999-01-01T00:00:00Z"}, {"debut": 1}):
        repondre(**faux)
        (o,) = client.get(chemin).json()["operations"]
        assert o["debut"] is None and o["fin"] == o["finie_le"]
    refus = client.get(chemin, headers={"Authorization": "Bearer x"})
    assert refus.status_code == 404


def test_chronologie_avec_une_horloge_decalee(client, suivi, analyse, repondre, registre):
    tard = constat(nom="fin") | {"date": "9999-12-31T23:00:00+00:00"}
    repondre(constat(nom="a") | {"date": "2025-03-06T10:00:00+00:00"}, tard)
    suivi.avancer()
    chemin = f"/api/chronologie?affaire={AFFAIRE}"
    registre.avance = 3600
    vue = client.get(chemin).json()
    a, fin = vue["constats"]
    assert a["date"] == vue["premier"] == "2025-03-06T09:00:00Z"
    assert a["date_origine"] == "2025-03-06T10:00:00Z"
    assert client.get(f"{chemin}&debut=2025-03-06T09:30:00Z").json()["total"] == 1
    # Une horloge en retard ne pousse pas une date au-delà de l'an 9999.
    registre.avance = -86_400
    assert client.get(chemin).json()["constats"][1]["date"].startswith("9999-12-30")
    registre.avance = 0
    a = client.get(chemin).json()["constats"][0]
    assert a["date"] == a["date_origine"] == "2025-03-06T10:00:00Z"
    # Les résultats d'une analyse gardent toujours l'heure de la preuve.
    registre.avance = 3600
    assert lire(client, analyse)["constats"][0]["date"] == "2025-03-06T10:00:00Z"


def test_verser_les_journaux_d_un_disque(client, suivi, analyse, repondre, registre):
    chemin, corps = f"/api/analyses/{analyse}/journaux", {"motif": "Suite"}
    assert client.post(chemin, json=corps).status_code == 404
    sorties = {"constats.jsonl": hashlib.sha256(b"").hexdigest()}
    dossier = repondre(sha256_sorties=sorties | {"bruts/journaux-windows.zip": "c" * 64})
    suivi.avancer()
    assert client.post(chemin, json=corps).status_code == 409
    (dossier / "bruts").mkdir()
    archive = dossier / "bruts" / "journaux-windows.zip"
    archive.symlink_to("/etc/passwd")
    assert client.post(chemin, json=corps).status_code == 409
    archive.unlink()
    archive.write_bytes(b"zip")
    autre = {"Authorization": "Bearer moussa"}
    assert client.post(chemin, json=corps, headers=autre).status_code == 404
    assert client.post(chemin, json=corps).json() == {"id": str(PREUVE), "avertissement": None}
    (extrait,) = registre.extraits
    assert extrait["contenu"] == b"zip" and extrait["sha256"] == "c" * 64
    assert extrait["motif"] == "Suite" and "Journaux Windows" in extrait["nature"]
    assert client.post(chemin, json=corps | {"genre": "web"}).status_code == 404
    assert client.post(chemin, json=corps | {"genre": "../x"}).status_code == 422
    (dossier / "manifeste.json").write_text((dossier / "manifeste.json").read_text() + " ")
    assert client.post(chemin, json=corps).status_code == 409


def test_verser_les_journaux_web_d_un_disque(client, suivi, analyse, repondre, registre):
    sorties = {"constats.jsonl": hashlib.sha256(b"").hexdigest()}
    dossier = repondre(sha256_sorties=sorties | {"bruts/journaux-web.zip": "d" * 64})
    suivi.avancer()
    (dossier / "bruts").mkdir()
    (dossier / "bruts" / "journaux-web.zip").write_bytes(b"web")
    corps = {"motif": "Suite", "genre": "web"}
    assert client.post(f"/api/analyses/{analyse}/journaux", json=corps).status_code == 201
    (extrait,) = registre.extraits
    assert extrait["contenu"] == b"web" and extrait["prefixe"] == "journaux-web"
    assert "serveurs web" in extrait["nature"]


def test_verser_les_documents_d_un_disque(client, suivi, analyse, repondre, registre):
    sorties = {"constats.jsonl": hashlib.sha256(b"").hexdigest()}
    dossier = repondre(sha256_sorties=sorties | {"bruts/documents.zip": "e" * 64})
    suivi.avancer()
    (dossier / "bruts").mkdir()
    (dossier / "bruts" / "documents.zip").write_bytes(b"docs")
    corps = {"motif": "Suite", "genre": "documents"}
    assert client.post(f"/api/analyses/{analyse}/journaux", json=corps).status_code == 201
    (extrait,) = registre.extraits
    assert extrait["contenu"] == b"docs" and extrait["prefixe"] == "documents"


def test_analyse_echouee_sans_manifeste(client, suivi, analyse, analyses):
    dossier = analyses / "volatility" / "resultats" / analyse
    dossier.mkdir()
    (dossier / "etat.json").write_text('{"etat": "echouee", "message": "Symboles absents."}')
    suivi.avancer()
    assert fiche(client)["message"] == "Symboles absents."


def test_texte_hostile_garde_mais_nettoye(client, suivi, analyse, repondre):
    repondre(constat(nom="a\0b\ud800<script>"))
    suivi.avancer()
    assert lire(client, analyse)["constats"][0]["donnees"]["nom"] == "a\ufffdb?<script>"


@pytest.mark.parametrize(
    "options",
    [
        {"brut": b"pas du json\n"},
        {"brut": b"[" * 100_000},
        {"brut": json.dumps(constat(type="rapport")).encode()},
        {"brut": json.dumps(constat(pid=float("nan"))).encode()},
        {"brut": json.dumps(constat(pid={"a": 1})).encode()},
        {"sha256_entree": "cd" * 32},
        {"sha256_sorties": {"constats.jsonl": "0" * 64}},
        {"etat": "inconnu"},
    ],
)
def test_resultat_refuse(client, suivi, analyse, repondre, options, registre):
    repondre(constat(), **options)
    suivi.avancer()
    vue = fiche(client)
    assert vue["etat"] == "echouee" and "refusé" in vue["message"]
    assert vue["constats"] is None
    assert registre.fins[0][1]["etat"] == "echouee"


@pytest.mark.parametrize("fichier", ["etat.json", "manifeste.json", "constats.jsonl"])
@pytest.mark.parametrize("piege", ["lien", "tube", "dossier"])
def test_fichier_piege(client, suivi, analyse, repondre, tmp_path, fichier, piege):
    cible = repondre(constat()) / fichier
    if piege == "lien":
        cible.rename(tmp_path / "secret")
        cible.symlink_to(tmp_path / "secret")
    else:
        cible.unlink()
        cible.mkdir() if piege == "dossier" else os.mkfifo(cible)
    suivi.avancer()
    assert "fichier ordinaire" in fiche(client)["message"]


def test_dossier_remplace_par_un_lien(client, suivi, analyse, repondre, tmp_path):
    dossier = repondre(constat())
    dossier.rename(tmp_path / "ailleurs")
    dossier.symlink_to(tmp_path / "ailleurs")
    suivi.avancer()
    assert fiche(client)["etat"] == "echouee"


def exporter(client):
    return client.post("/api/exports", json={"affaire_id": str(AFFAIRE), "motif": "Juge"})


def test_export(client, suivi, analyse, repondre, registre, analyses):
    repondre(constat(nom="=cmd()"), constat(nom="svchost.exe", ppid=2), constat("connexion"))
    suivi.avancer()
    r = exporter(client)
    assert r.status_code == 200, r.text
    assert 'filename="2026-12-t-' in r.headers["content-disposition"]
    assert registre.exports == [{"sha256": hashlib.sha256(r.content).hexdigest(), "motif": "Juge"}]
    archive = zipfile.ZipFile(io.BytesIO(r.content))
    racine = "analyses/001-volatility-m.raw"
    assert set(archive.namelist()) == {
        "LISEZ-MOI.txt", "affaire.json", "journal.json", "journal.csv", "analyses.json",
        "liens.json",
        f"{racine}/manifeste.json", f"{racine}/processus.csv", f"{racine}/connexion.csv",
        "EMPREINTES.sha256",
    }  # fmt: skip
    for ligne in archive.read("EMPREINTES.sha256").decode().splitlines():
        sha256, nom = ligne.split("  ", 1)
        assert hashlib.sha256(archive.read(nom)).hexdigest() == sha256

    def tableau(nom):
        return list(csv.DictReader(io.StringIO(archive.read(nom).decode("utf-8-sig"))))

    lignes = tableau(f"{racine}/processus.csv")
    assert [x["donnee nom"] for x in lignes] == ["'=cmd()", "svchost.exe"]
    assert [x["donnee ppid"] for x in lignes] == ["", "2"]
    assert lignes[0]["sources"] == "bruts/windows.pslist.json:0"
    assert tableau("journal.csv")[0]["motif"] == "'=1+1"
    assert sorted(p.name for p in analyses.iterdir()) == [
        "documents", "extraction", "hayabusa", "plaso", "programme", "sleuthkit", "suricata",
        "volatility", "web", "zeek",
    ]  # fmt: skip


def test_export_refuse(client, suivi, analyse, repondre, registre):
    registre.code_export = 403
    assert exporter(client).status_code == 403

    dossier = repondre(constat())
    suivi.avancer()
    registre.code_export, registre.exports = 201, []
    (dossier / "manifeste.json").write_text("{}")
    r = exporter(client)
    assert r.status_code == 409 and "changé" in r.json()["detail"]
    assert registre.exports == []


def test_extraire_un_fichier_du_disque(client, suivi, analyses, registre):
    demande = {"copie_id": str(COPIE), "outil": "sleuthkit", "motif": "Disque"}
    disque = client.post("/api/analyses", json=demande).json()["id"]
    fichier = {"nature": "fichier", "octets": 12, "entree_reutilisee": False, "efface": True,
               "chemin": "/Temp/outil.exe", "entree": "30-128-1", "partition": 63}  # fmt: skip
    ecrire_resultat(
        analyses / "sleuthkit" / "resultats" / disque,
        *(constat("fichier_disque", **fichier | autre) for autre in (
            {}, {"nature": "dossier"}, {"octets": 0}, {"entree_reutilisee": True})),
        constat(),
    )  # fmt: skip
    suivi.avancer()
    chemin = f"/api/analyses/{disque}/fichiers"

    def demander(numero, **options):
        return client.post(chemin, json={"numero": numero, "motif": "Suspect"}, **options)

    assert [demander(n).status_code for n in (2, 3, 4, 5, 6)] == [409, 409, 409, 404, 404]
    assert demander(1, headers={"Authorization": "Bearer moussa"}).status_code == 404
    r = demander(1)
    assert r.status_code == 201, r.text
    assert demander(1).status_code == 409
    assert registre.demandes[-1]["objet"] == "/Temp/outil.exe"
    extraction = r.json()["id"]
    suivi.avancer()
    recue = json.loads((analyses / "extraction/demandes" / f"{extraction}.json").read_text())
    assert recue["precisions"] == {
        nom: fichier[nom] for nom in ("chemin", "entree", "partition", "octets", "efface")
    }
    dossier = analyses / "extraction" / "resultats" / extraction
    lignes = (json.dumps(constat("fichier_extrait")) + "\n").encode()
    ecrire_resultat(dossier, brut=lignes, sha256_sorties={
        "constats.jsonl": hashlib.sha256(lignes).hexdigest(),
        "bruts/fichier-extrait.zip": "e" * 64,
    })  # fmt: skip
    (dossier / "bruts").mkdir()
    (dossier / "bruts" / "fichier-extrait.zip").write_bytes(b"zip")
    suivi.avancer()
    corps = {"motif": "Suite", "genre": "fichier"}
    assert client.post(f"/api/analyses/{extraction}/journaux", json=corps).status_code == 201
    (extrait,) = registre.extraits
    assert extrait["prefixe"] == "fichier" and extrait["nature"].endswith(": /Temp/outil.exe")
