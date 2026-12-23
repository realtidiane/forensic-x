import gzip
import io
import json
import tarfile
import time
import uuid
import zipfile
from collections import Counter

import pytest

from moteur_web import echange, moteur
from moteur_web.echange import Dossiers, empreinte, parcourir
from moteur_web.formats import lire_apache, reconnaitre
from moteur_web.indices import chercher

IDENTIFIANT = str(uuid.uuid4())
IIS = """#Software: Microsoft Internet Information Services 10.0
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) \
sc-status sc-bytes
2026-01-02 03:04:05 10.0.0.1 GET /a.aspx id=1 443 - 203.0.113.9 Mozilla/5.0+(X11) 200 512
2026-01-02 03:04:06 coupée
#Fields: date time c-ip cs-method cs-uri-stem sc-status
2026-01-02 03:04:07 203.0.113.9 POST /b.aspx 500
"""


def ligne(client="10.0.0.5", adresse="/", statut=200, heure="10:00:00", logiciel="Mozilla/5.0"):
    return (
        f'{client} - - [02/Jan/2026:{heure} +0200] "GET {adresse} HTTP/1.1" {statut} 12 "-"'
        f' "{logiciel}"\n'
    )


@pytest.fixture
def analyser(tmp_path):
    d = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    for dossier in vars(d).values():
        dossier.mkdir()

    def _analyser(contenu, nom="access.log"):
        copie = d.copies / nom
        copie.write_bytes(contenu.encode() if isinstance(contenu, str) else contenu)
        demande = {"version": 1, "fichier": nom, "sha256": empreinte(copie)}
        (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
        parcourir(d, moteur.analyser)
        resultat = d.resultats / IDENTIFIANT
        constats = resultat / "constats.jsonl"
        lus = [json.loads(x) for x in constats.open()] if constats.exists() else []
        return json.loads((resultat / "etat.json").read_text()), lus, resultat

    return _analyser


def de(constats, type_):
    return [c for c in constats if c["type"] == type_]


def zipper(fichiers):
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w", zipfile.ZIP_DEFLATED) as z:
        for nom, contenu in fichiers.items():
            z.writestr(nom, contenu)
    return tampon.getvalue()


def test_journal_simple(analyser):
    attaque = ligne("203.0.113.9", "/?id=1%27%20or%201=1", logiciel="sqlmap/1.8")
    etat, constats, resultat = analyser(ligne() + "n'importe quoi\n" + attaque)
    assert etat["etat"] == "terminee"
    assert "Requêtes : 2. Visiteurs : 2, dont 1 avec" in etat["message"]
    assert "Lignes incomprises, laissées de côté : 1." in etat["message"]
    suspect, ordinaire = de(constats, "visiteur_web")
    assert suspect["donnees"]["adresse"] == "203.0.113.9"
    assert "sqlmap (1)\ninjection SQL (1)" in suspect["donnees"]["indices"]
    assert ordinaire["donnees"]["indices"] is None
    seconde = de(constats, "requete_web")[1]
    assert seconde["date"] == "2026-01-02T08:00:00+00:00"
    assert seconde["donnees"]["journal"] == "access.log" and seconde["donnees"]["ligne"] == 3
    brut = (resultat / "bruts" / "requetes.txt").read_text().splitlines()
    assert brut[seconde["sources"][0]["ligne"]] == attaque.strip()


def test_iis(analyser):
    etat, constats, _ = analyser(IIS, "u_ex260102.log")
    a, b = [c["donnees"] for c in de(constats, "requete_web")]
    assert (a["adresse"], a["logiciel"], a["octets"]) == ("/a.aspx?id=1", "Mozilla/5.0 (X11)", 512)
    assert (b["methode"], b["statut"], b["logiciel"]) == ("POST", 500, None)
    assert "Lignes incomprises, laissées de côté : 1." in etat["message"]


def test_archives(analyser):
    journaux = {"a/access.log.1": ligne(), "a/access.log.2.gz": gzip.compress(ligne().encode()),
                "a/error.log": "[error] rien\n"}  # fmt: skip
    etat, constats, _ = analyser(zipper(journaux), "serveur.zip")
    assert "Journaux lus : 2." in etat["message"] and "(error.log)" in etat["message"]
    noms = [c["donnees"]["journal"] for c in de(constats, "requete_web")]
    assert noms == ["a/access.log.1", "a/access.log.2.gz"]


def test_archive_tar(analyser):
    tampon = io.BytesIO()
    with tarfile.open(fileobj=tampon, mode="w:gz") as t:
        fiche = tarfile.TarInfo("log/access.log")
        fiche.size = len(ligne())
        t.addfile(fiche, io.BytesIO(ligne().encode()))
        lien = tarfile.TarInfo("log/lien.log")
        lien.type, lien.linkname = tarfile.SYMTYPE, "/etc/passwd"
        t.addfile(lien)
    etat, constats, _ = analyser(tampon.getvalue(), "log.tar.gz")
    assert etat["etat"] == "terminee" and len(de(constats, "requete_web")) == 1


def test_archive_tar_coupee(analyser):
    tampon = io.BytesIO()
    with tarfile.open(fileobj=tampon, mode="w:gz") as t:
        for n in range(200):
            contenu = "".join(ligne(adresse=f"/{uuid.uuid4()}") for _ in range(20)).encode()
            fiche = tarfile.TarInfo(f"log/access.log.{n}")
            fiche.size = len(contenu)
            t.addfile(fiche, io.BytesIO(contenu))
    etat, constats, _ = analyser(tampon.getvalue()[:-40_000], "log.tar.gz")
    assert etat["etat"] == "partielle" and len(de(constats, "requete_web")) > 100


def test_journal_compresse_coupe(analyser):
    """Ce qui est lisible est gardé, et l'analyste sait qu'il en manque."""
    lignes = "".join(ligne(adresse=f"/{uuid.uuid4()}") for _ in range(2000))
    etat, constats, _ = analyser(gzip.compress(lignes.encode())[:-4000], "access.log.gz")
    assert etat["etat"] == "partielle" and "abîmés ou lus en partie : 1" in etat["message"]
    assert 100 < len(de(constats, "requete_web")) < 2000


@pytest.mark.parametrize("contenu", [b"", b"\x1f\x8b", b"PK\x03\x04", bytes(5000), b"bonjour\n"])
def test_refus(analyser, contenu):
    etat, constats, _ = analyser(contenu)
    assert etat["etat"] == "echouee" and not constats
    assert "Aucun journal de serveur web reconnu" in etat["message"]


def test_archive_qui_se_deplie_sans_fin(analyser, monkeypatch):
    monkeypatch.setattr(moteur, "OCTETS_MAX", 1000)
    etat, _, _ = analyser(gzip.compress(ligne().encode() * 1000))
    assert etat["etat"] == "echouee" and "50 Go" in etat["message"]


def test_annulation(analyser, tmp_path, monkeypatch):
    monkeypatch.setattr(echange, "_annulation", None)
    (tmp_path / "demandes" / f"{IDENTIFIANT}.annulation").touch()
    etat, constats, _ = analyser(ligne())
    assert etat["etat"] == "annulee" and not constats


def test_trop_de_requetes(analyser, monkeypatch):
    monkeypatch.setattr(moteur, "REQUETES_MAX", 20)
    bruit = "".join(ligne(adresse=f"/{n}") for n in range(100))
    essais = "".join(ligne("1.2.3.4", f"/?id={n} union select 1", 404) for n in range(100))
    reussie = ligne("1.2.3.4", "/?id=7 union select 1", 200)
    etat, constats, _ = analyser(bruit + essais + reussie)
    gardees = [c["donnees"] for c in de(constats, "requete_web")]
    assert len(gardees) == 20 and "20 requêtes sont ici" in etat["message"]
    assert all(x["indices"] for x in gardees)
    # La seule qui a réussi n'est pas noyée par les essais refusés.
    assert [x["statut"] for x in gardees].count(200) == 1


def test_partage():
    a, b, c = ("a", ("x",), 2), ("b", (), 2), ("c", (), 2)
    parts = moteur.partager(Counter({a: 5, b: 1, c: 50}), 10)
    assert parts == {a: 5, b: 1, c: 4}


def test_exploration(analyser):
    sondes = "".join(ligne("1.2.3.4", f"/p{n}.php", 404) for n in range(20))
    autres = "".join(ligne("1.2.3.5", f"/p{n % 3}.php", 404) for n in range(20))
    _, constats, _ = analyser(sondes + autres)
    a, b = [c["donnees"] for c in de(constats, "visiteur_web")]
    assert a["adresse"] == "1.2.3.4" and "20 scripts absents demandés" in a["indices"]
    assert b["indices"] is None


def test_compte_choisi_pour_tromper():
    r = lire_apache('1.2.3.4 - 9.9.9.9 - x [02/Jan/2026:10:00:00 +0200] "GET / HTTP/1.1" 401 1')
    assert (r.client, r.compte) == ("1.2.3.4", "9.9.9.9 - x")


@pytest.mark.parametrize(
    "texte",
    [
        '1.2.3.4 - - [02/Jan/2026:10:00:00 +0200] "GET / HTTP/1.1" 200 12',
        'site.test:80 1.2.3.4 - - [02/Jan/2026:10:00:00 +0200] "GET / HTTP/1.1" 200 - "-" "x"',
        '1.2.3.4 - jean dupont [02/Jan/2026:10:00:00 +0200] "GET /a b HTTP/1.1" 200 12 "-" "x"',
        '1.2.3.4 - - [02/Jan/2026:10:00:00 +0200] "\\x16\\x03\\"" 400 226 "-" "-" 0.004',
        '::1 - - [02/Jan/2026:10:00:00 +0200] "-" 408 0 "-" "-"',
    ],
)
def test_lignes_apache(texte):
    assert lire_apache(texte).client in ("1.2.3.4", "::1")


@pytest.mark.parametrize(
    "texte",
    ["", "a b c [x] y", '1.2.3.4 - - [99/Jan/2026:10:00:00 +0200] "GET /" 200 1',
     '1.2.3.4 - - [02/Foo/2026:10:00:00 +0200] "GET /" 200 1'],
)  # fmt: skip
def test_lignes_refusees(texte):
    assert lire_apache(texte) is None


@pytest.mark.parametrize(
    ("adresse", "indice"),
    [
        ("/?id=1%2520UNION%2520SELECT%2520a", "injection SQL"),
        ("/?id=1 into outfile 'x'", "injection SQL"),
        ("/fi/?page=../../../../etc/hosts", "lecture de fichiers du serveur"),
        ("/fi/?page=C:\\xampp\\data.txt", "lecture de fichiers du serveur"),
        ("/tmpbiwuc.php?cmd=dir", "commande du système"),
        ("/ping?ip=127.0.0.1;cat /x", "commande du système"),
        ("/uploads/a.php", "script appelé dans un dossier de dépôt"),
        ("/dvwa/c99.php", "nom d'une porte dérobée connue"),
        ("/.git/config", "fichier sensible demandé"),
        ("/?s=<?=file_put_contents(1)", "code PHP injecté"),
    ],
)
def test_indices(adresse, indice):
    assert indice in chercher(adresse, None, None)


@pytest.mark.parametrize(
    "adresse",
    [
        "/", "/recherche?q=select+a+union+card", "/images/logo.png", "/articles/c99-norme.html",
        "/?q=salt+and+pepper", "/blog/sleep-better", "/a/../b", "/files/rapport.pdf",
        "/aide?command", "/?nom=l'or+noir", "/.well-known/security.txt", "/cat;id=4",
    ],
)  # fmt: skip
def test_adresses_ordinaires(adresse):
    assert chercher(adresse, "Mozilla/5.0", "https://exemple.test/?q=nmap") == ()


@pytest.mark.parametrize(
    "piege",
    ["/tmp/" * 13_000, "a" * 65_000, "' or " * 13_000, "%25" * 20_000, '\\"' * 30_000, " " * 65_000,
     "union " * 10_000, "[" * 65_000, "a - - [" * 9_000],
)  # fmt: skip
def test_ligne_hostile_lue_vite(piege):
    debut = time.monotonic()
    chercher(piege, piege, piege)
    lire_apache(piege)
    lire_apache(ligne(adresse=piege).strip())
    lire_apache(f'1.2.3.4 - {piege} [02/Jan/2026:10:00:00 +0200] "GET / HTTP/1.1" 200 12')
    reconnaitre([piege] * 3)
    assert time.monotonic() - debut < 2
