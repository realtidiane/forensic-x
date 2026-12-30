import hashlib
import io
import zipfile
from datetime import UTC, datetime
from typing import get_args

import pytest
from conftest import AFFAIRE, PREUVE, constat

from forensicx_noyau import rapport, redaction
from forensicx_noyau.resultats import TypeConstat


@pytest.fixture
def ecrire(client, repondre, suivi, analyse):
    """Trois constats importés, puis de quoi écrire une phrase qui les cite."""
    repondre(
        constat(nom="mal\u202egpj.exe", ligne_de_commande="<script>alert(1)</script>"),
        constat("connexion", adresse_distante="203.0.113.9", port_distant=443),
        constat(nom="svchost.exe", pid=4100),
    )
    suivi.avancer()

    def _ecrire(texte, *numeros, code=201, nature="fait", analyse_id=analyse):
        r = client.post("/api/rapport/phrases", json={
            "affaire_id": str(AFFAIRE), "nature": nature, "texte": texte,
            "constats": [{"analyse_id": analyse_id, "numero": n} for n in numeros],
        })  # fmt: skip
        assert r.status_code == code, r.text
        return r.json()

    return _ecrire


def lire(client):
    return client.get("/api/rapport", params={"affaire": str(AFFAIRE)}).json()


def valider(client, code):
    r = client.post(
        "/api/rapport/validation", json={"affaire_id": str(AFFAIRE), "motif": "Relu <i>"}
    )
    assert r.status_code == code, r.text
    return r.json()


def test_une_phrase_cite_des_constats_qui_existent(client, ecrire, registre):
    ecrire("Sans preuve.", code=422)
    ecrire("Constat inventé.", 9, code=409)
    ecrire("Autre affaire.", 1, code=409, analyse_id=str(PREUVE))
    assert registre.phrases == []
    phrase = ecrire("Le poste a joint 203.0.113.9.", 2, 2)["id"]
    (p,) = lire(client)["phrases"]
    assert [c["numero"] for c in p["constats"]] == [2]
    assert (p["change"], p["absentes"], p["acteur"]) == (False, [], "Fatou (fatou)")

    corps = {"affaire_id": str(AFFAIRE), "motif": "Imprécis"}
    assert client.post(f"/api/rapport/phrases/{phrase}/retrait", json=corps).status_code == 204
    assert lire(client)["phrases"] == []


def test_proposition_sans_ia(client, ecrire, analyse, registre):
    r = client.post("/api/rapport/proposition", json={
        "affaire_id": str(AFFAIRE), "constats": [
            {"analyse_id": analyse, "numero": n} for n in (3, 1)],
    })  # fmt: skip
    texte = r.json()["texte"]
    assert texte.startswith(
        "Dans « ../m.raw », le 06/03/2025 à 17:59:20 UTC, le processus « svchost.exe » (PID 4100) a"
        " démarré. Dans"
    )
    assert registre.phrases == []
    ecrire(texte, 3, 1)
    assert lire(client)["phrases"][0]["absentes"] == []


def test_un_constat_modifie_se_voit(client, ecrire, pool):
    ecrire("Le poste a joint 203.0.113.9.", 2)
    with pool.connection() as conn:
        conn.execute("""UPDATE noyau.constat SET donnees = donnees || '{"port_distant": 80}'""")
    assert lire(client)["phrases"][0]["change"]
    assert "a changé" in valider(client, 409)["detail"]


def test_brouillon_puis_rapport_valide(client, ecrire, registre, analyses, analyse):
    assert "aucune phrase" in valider(client, 409)["detail"]
    ecrire("Il a sans doute servi à l'intrus.", 1, 2, nature="interpretation")
    ecrire("Un programme au nom trompeur a tourné le 6 mars 2025 à 17:59.", 1)
    brouillon = client.get("/api/rapport/brouillon", params={"affaire": str(AFFAIRE)})
    assert "BROUILLON" in brouillon.text and "sandbox" in brouillon.headers[
        "Content-Security-Policy"
    ]  # fmt: skip

    registre.code_rapport = 403
    valider(client, 403)
    assert lire(client)["valides"] == []
    registre.code_rapport = 201
    fait = valider(client, 201)
    assert fait["numero"] == 1
    page = client.get(f"/api/rapport/valides/{fait['id']}")
    assert hashlib.sha256(page.content).hexdigest() == registre.rapports[0]["sha256"]
    assert 'filename="2026-12-t-rapport-1.html"' in page.headers["Content-Disposition"]
    assert "BROUILLON" not in page.text and "Rapport n° 1, validé par" in page.text
    # Les faits d'abord, et rien de ce qui vient d'une preuve ne devient du HTML.
    assert page.text.index("nom trompeur") < page.text.index(
        "servi à l'intrus".replace("'", "&#x27;")
    )
    assert "<script" not in page.text and "<b>Sow" not in page.text and "<i>" not in page.text
    assert "mal[U+202E]gpj.exe" in page.text
    # De la phrase au constat, à l'analyse, à la copie et à l'original.
    assert '[<a href="#c1">C1</a>, <a href="#c2">C2</a>]' in page.text
    assert 'id="c1"' in page.text and "windows.pslist.json ligne 0" in page.text
    assert "expertise judiciaire" in page.text

    archive = client.post("/api/exports", json={"affaire_id": str(AFFAIRE), "motif": "x"})
    with zipfile.ZipFile(io.BytesIO(archive.content)) as z:
        assert z.read("rapports/rapport-1.html") == page.content

    (analyses / "volatility" / "resultats" / analyse / "manifeste.json").write_text("{}")
    assert "manifeste" in valider(client, 409)["detail"]


def test_un_rapport_modifie_dans_la_base_est_refuse(client, ecrire, pool):
    ecrire("Un programme a tourné.", 1)
    identifiant = valider(client, 201)["id"]
    with pool.connection() as conn:
        conn.execute("UPDATE noyau.rapport SET contenu = 'faux', sha256 = 'faux'")
    assert client.get(f"/api/rapport/valides/{identifiant}").status_code == 409


def test_acces(client, ecrire):
    ecrire("Un programme a tourné.", 1)
    identifiant = valider(client, 201)["id"]
    for chemin in ("", "/brouillon", f"/valides/{identifiant}"):
        r = client.get(
            f"/api/rapport{chemin}", params={"affaire": str(AFFAIRE)},
            headers={"Authorization": "Bearer moussa"},
        )  # fmt: skip
        assert r.status_code == 404


@pytest.mark.parametrize(("phrase", "absentes"), [
    ("Le 6 mars 2025 à 17 h 59, evil.exe (PID 4100) a joint 203.0.113.9:443.", []),
    ("Le 2025-03-06 à 17:59:20 sur poste.raw.", []),
    ("Le 7 mars 2025, evil.exe a joint 203.0.113.99.", ["7 mars 2025", "203.0.113.99"]),
    ("autre.exe, PID 410.", ["autre.exe", "410"]),
    ("Un programme inconnu a tourné.", []),
    ("Il s'est arrêté à 18:01:02, joint par [fe80::1:2]:80.", ["fe80::1:2", "80"]),
    ("Commande « evil.exe  -p 12 », puis « evil.exe -p 13 ».", ["13"]),
])  # fmt: skip
def test_valeurs_absentes(phrase, absentes):
    date = datetime(2025, 3, 6, 17, 59, 20, tzinfo=UTC)
    c = {
        "date": date, "date_origine": date, "preuve_id": PREUVE,
        "donnees": {"nom": "Evil.exe", "pid": 4100, "adresse": "203.0.113.9", "port": 443,
                    "commande": "Evil.exe\n-p 12 -x", "fin": "2025-03-06T18:01:02+00:00"},
    }  # fmt: skip
    assert rapport.valeurs_absentes(phrase, [c], [{"id": PREUVE, "nom": "poste.raw"}]) == absentes


@pytest.mark.parametrize(("type_", "type_date", "donnees", "attendu"), [
    ("connexion", None, {"protocole": "TCPv6", "adresse_locale": "fe80::1", "port_local": 80,
     "adresse_distante": "::", "port_distant": 0, "etat": "", "pid": None, "processus": None},
     "la mémoire contient une connexion TCPv6 entre l'adresse locale [fe80::1]:80 et l'adresse"
     " distante [::]:0."),
    ("execution_programme", "modification", {"programme": "a.exe", "preuve": "ShimCache"},
     "d'après ShimCache, Windows a connu le programme « a.exe », modifié à cette date. Cette trace"
     " ne prouve pas qu'il a été lancé."),
    ("fichier", "capture", {"origine": "10.0.0.1", "destination": "10.0.0.2", "genre": None,
     "octets": 1, "envoye_par_origine": False, "nom": "a.zip", "sha256": None},
     "un fichier « a.zip » de type inconnu (1 octet) est passé de 10.0.0.2 à 10.0.0.1."),
    ("fichier_disque", None, {"chemin": "/a", "nature": "fichier", "efface": True, "octets": 0},
     "le fichier effacé « /a » (0 octet) a laissé une trace."),
    ("alerte", "capture", {"regle": "R", "gravite": "high", "origine": "10.0.0.1",
     "port_origine": 5, "destination": "10.0.0.2", "port_destination": 80},
     "une règle de détection a signalé « R », de gravité élevée, de 10.0.0.1:5 vers 10.0.0.2:80."
     " C'est un indice à vérifier."),
    ("partition", "formatage", {"nom": "CLE", "systeme": "FAT32", "octets": 512,
     "heure_locale": True, "effaces_avant_formatage": 16},
     "la partition « CLE », FAT32, 512 octets, porte cette date, à l'heure de l'ordinateur, au fuseau"
     " inconnu, comme date de formatage. Les 16 fichiers créés avant sont tous effacés."),
    ("courriel", "envoi", {"de": "a@x.test", "a": "b@x.test", "sujet": "Dossier", "recupere": True,
     "pieces": "x.zip"},
     "un courriel intitulé « Dossier » a été envoyé de « a@x.test » à « b@x.test », avec 1 pièce(s)"
     " jointe(s) : x.zip. Cet élément était effacé, il a été retrouvé dans une zone libre."),
    ("document", "modification", {"fichier": "/a.jpg", "contenu": "document Word", "efface": True,
     "modifie_par": "Awa", "sha256": "ab", "remarque": "Le nom annonce .jpg."},
     "le fichier effacé « /a.jpg » (document Word) a été enregistré par « Awa », d'après ses"
     " propres données. Le nom annonce .jpg. Son empreinte SHA-256 est ab."),
    ("fichier_ouvert", "ouverture", {"cible": "D:\\a", "support": "CD ou DVD", "volume": "V",
     "utilisateur": "awa", "source": "document récent",
     "cliche_du": "2015-03-25T14:57:27+00:00"},
     "le compte awa a ouvert « D:\\a », sur CD ou DVD nommé « V » (document récent). Il vient d'une"
     " copie gardée par Windows le 25/03/2015 à 14:57:27 UTC."),
])  # fmt: skip
def test_une_phrase_ne_dit_que_le_constat(type_, type_date, donnees, attendu):
    constat = {"type": type_, "type_date": type_date, "date": None, "donnees": donnees}
    assert redaction.decrire(constat, "p.dd") == f"Dans « p.dd », {attendu}"


def test_chaque_type_de_constat_a_une_phrase():
    assert set(get_args(TypeConstat)) - set(redaction.PHRASES) == {"systeme"}
