import sqlite3
import zipfile

import pytest

from moteur_sleuthkit import traces

TACHES = "/Windows/System32/Tasks"
EDGE = "/Users/awa/AppData/Local/Microsoft/Edge/User Data/Default/History"
FIREFOX = "/Users/awa/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite"
WEBCACHE = "/Users/awa/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
TACHE = """<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Date>2024-02-06T21:49:21</Date><Author>PC\\awa</Author></RegistrationInfo>
  <Triggers>
    <TimeTrigger><StartBoundary>2024-02-09T21:46:24</StartBoundary>
      <Repetition><Interval>PT5M</Interval></Repetition></TimeTrigger>
    <LogonTrigger><Enabled>false</Enabled></LogonTrigger>
  </Triggers>
  <Principals><Principal id="Author"><RunLevel>HighestAvailable</RunLevel><UserId>awa</UserId>
  </Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions><Exec><Command>C:\\outil.exe</Command><Arguments>-x \\\\PC-1</Arguments></Exec></Actions>
</Task>"""


def fichier(chemin, entree="30-128-3", **donnees):
    return {
        "type": "fichier_disque", "sources": [{"fichier": "f", "ligne": 1}],
        "donnees": {
            "chemin": chemin, "entree": entree, "partition": 63, "nature": "fichier",
            "efface": False, "octets": 10, "cree_le": "2024-02-06T21:49:21+00:00",
            "modifie_le": "2024-02-06T22:15:47+00:00",
        } | donnees,
    }  # fmt: skip


@pytest.fixture
def lire(tmp_path):
    def _lire(*fichiers):
        """Chaque fichier est un couple : son constat, puis son contenu."""
        contenus = {c["donnees"]["entree"]: contenu for c, contenu in fichiers}

        def copier(entree, debut, cible):
            cible.write_bytes(contenus[entree])
            return bool(contenus[entree])

        (tmp_path / "bruts").mkdir()
        lues = traces.lire(
            (c for c, _ in fichiers), copier, tmp_path / "bruts", tmp_path / "travail"
        )
        assert {p.name for p in (tmp_path / "travail").iterdir()} <= {traces.ARCHIVE}
        return lues

    return _lire


def base(tmp_path, *requetes, wal=False) -> dict[str, bytes]:
    chemin = tmp_path / "base"
    c = sqlite3.connect(chemin, isolation_level=None)
    if wal:
        c.execute("PRAGMA journal_mode = WAL")
        c.execute("PRAGMA wal_autocheckpoint = 0")
    for requete in requetes:
        c.execute(requete)
    contenus = {p.name.removeprefix("base"): p.read_bytes() for p in tmp_path.glob("base*")}
    c.close()
    return contenus


CHROMIUM = (
    "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)",
    "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)",
    "CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER,"
    " received_bytes INTEGER, total_bytes INTEGER, tab_url TEXT)",
    "CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT)",
    "INSERT INTO urls VALUES (1, 'https://exemple.test/a', 'Accueil', 2)",
    "INSERT INTO visits VALUES (1, 1, 13351648405000000)",
    "INSERT INTO downloads VALUES (1, 'C:\\a.zip', 13351648406000000, 5, 9, 'https://p.test/')",
    "INSERT INTO downloads_url_chains VALUES (1, 0, 'https://court.test/'), (1, 1, 'https://a/z')",
)


def test_tache(lire):
    lues = lire(
        (fichier(f"{TACHES}/Microsoft/Windows/X", "1-128-1"), TACHE.encode("utf-16")),
        (fichier(f"{TACHES}/Sauvegarde", "2-128-1"), TACHE.encode("utf-16")),
    )
    assert (lues.taches, lues.illisibles) == (2, [])
    c = lues.constats[0]
    # Celles que Windows range à part passent après.
    assert (c["type"], c["donnees"]["nom"]) == ("tache_planifiee", "Sauvegarde")
    assert (c["date"], c["type_date"]) == ("2024-02-06T21:49:21+00:00", "creation")
    attendu = {
        "commande": "C:\\outil.exe", "arguments": "-x \\\\PC-1", "compte": "awa",
        "declencheurs": "à une date, à partir de 2024-02-09T21:46:24, toutes les PT5M\n"
        "à l'ouverture de session (désactivé)",
        "privileges_eleves": True, "active": True, "cachee": True, "auteur": "PC\\awa",
        "date_declaree": "2024-02-06T21:49:21", "modifie_le": "2024-02-06T22:15:47+00:00",
    }  # fmt: skip
    assert attendu.items() <= c["donnees"].items()


@pytest.mark.parametrize(
    "contenu", [b"", b"MZ\0\0", b"<Autre/>", b"<!DOCTYPE a [<!ENTITY b 'c'>]><Task/>"]
)
def test_tache_illisible(lire, contenu):
    lues = lire((fichier(f"{TACHES}/X"), contenu))
    assert (lues.constats, lues.illisibles) == ([], [f"{TACHES}/X"])


def test_chromium(lire, tmp_path):
    lues = lire((fichier(EDGE), base(tmp_path, *CHROMIUM)[""]))
    visite, telechargement = lues.constats
    assert lues.historiques == 1
    assert (visite["type"], visite["type_date"]) == ("visite_web", "visite")
    assert visite["date"] == "2024-02-05T23:13:25+00:00"
    attendu = {
        "adresse": "https://exemple.test/a", "titre": "Accueil", "visites": 2,
        "utilisateur": "awa", "navigateur": "Edge", "profil": "Default",
    }  # fmt: skip
    assert attendu.items() <= visite["donnees"].items()
    attendu = {
        "adresse": "https://a/z", "cible": "C:\\a.zip", "octets": 5, "complet": False,
        "page": "https://p.test/",
    }  # fmt: skip
    assert attendu.items() <= telechargement["donnees"].items()


def test_visites_pas_encore_rangees(lire, tmp_path):
    """Navigateur ouvert à la copie du disque : l'essentiel est encore à côté de la base."""
    contenus = base(tmp_path, *CHROMIUM, wal=True)
    lues = lire(
        (fichier(EDGE), contenus[""]), (fichier(f"{EDGE}-wal", "31-128-1"), contenus["-wal"])
    )
    assert len(lues.constats) == 2
    with zipfile.ZipFile(tmp_path / "bruts" / traces.ARCHIVE) as z:
        assert z.namelist() == ["volume-63/30-128-3", "volume-63/31-128-1"]


def test_base_lue_en_partie(lire, tmp_path):
    lues = lire((fichier(EDGE), base(tmp_path, *CHROMIUM[:2], *CHROMIUM[4:6])[""]))
    assert len(lues.constats) == 1 and lues.illisibles == [EDGE]


def test_firefox(lire, tmp_path):
    contenu = base(
        tmp_path,
        "CREATE TABLE moz_places(id INTEGER, url TEXT, title TEXT, visit_count INTEGER)",
        "CREATE TABLE moz_historyvisits(id INTEGER, place_id INTEGER, visit_date INTEGER)",
        "CREATE TABLE moz_annos(id INTEGER, place_id INTEGER, anno_attribute_id INTEGER,"
        " content TEXT, dateAdded INTEGER)",
        "CREATE TABLE moz_anno_attributes(id INTEGER, name TEXT)",
        "INSERT INTO moz_places VALUES (1, 'https://exemple.test/', NULL, 1)",
        "INSERT INTO moz_historyvisits VALUES (1, 1, 1707174805000000)",
        "INSERT INTO moz_anno_attributes VALUES (4, 'downloads/destinationFileURI')",
        "INSERT INTO moz_annos VALUES (1, 1, 4, 'file:///C:/mon%20outil.exe', 1707174806000000)",
    )[""]
    visite, telechargement = lire((fichier(FIREFOX), contenu)).constats
    assert visite["date"] == "2024-02-05T23:13:25+00:00"
    assert visite["donnees"]["titre"] is None
    assert telechargement["donnees"]["cible"] == "file:///C:/mon outil.exe"


def test_webcache(lire, monkeypatch):
    lignes = {
        "Containers": [
            {"ContainerId": 1, "Name": "Cookies\0"}, {"ContainerId": 2, "Name": "History\0"},
            {"ContainerId": 3, "Name": "MSHist012024020720240208\0"},
        ],
        "Container_2": [
            {"Url": "Visited: awa@ftp://192.0.2.1/a@b\0", "AccessedTime": 133_516_484_050_000_000,
             "AccessCount": 3},
            {"Url": None, "AccessedTime": 0, "AccessCount": 0},
        ],
        "Container_3": [
            {"Url": ":2024020720240208: awa@ftp://192.0.2.1/a@b", "AccessCount": 1,
             "AccessedTime": 133_516_484_050_000_000},
            {"Url": ":2024020720240208: awa@:Host: 192.0.2.1", "AccessedTime": 1},
            {"Url": ":2024020720240208: awa@file:///C:/secret.txt", "AccessedTime": 0},
        ],
    }  # fmt: skip

    class Base:
        def open(self, chemin):
            pass

        def close(self):
            pass

    monkeypatch.setattr(traces.pyesedb, "file", Base)
    monkeypatch.setattr(traces, "_table", lambda base, nom: iter(lignes[nom]))
    ftp, ouvert = lire((fichier(WEBCACHE), b"x")).constats
    assert (ftp["donnees"]["adresse"], ftp["donnees"]["visites"]) == ("ftp://192.0.2.1/a@b", 3)
    assert ftp["date"] == "2024-02-05T23:13:25+00:00"
    assert (ouvert["donnees"]["adresse"], ouvert["date"]) == ("file:///C:/secret.txt", None)


def test_webcache_abime(lire):
    assert lire((fichier(WEBCACHE), b"x" * 5000)).illisibles == [WEBCACHE]


def test_fichiers_ignores(lire):
    lues = lire(
        (fichier("/History"), b"x"), (fichier(EDGE, efface=True), b"x"),
        (fichier(f"{EDGE}-journal"), b"x"), (fichier(f"{TACHES}/X", nature="dossier"), b"x"),
    )  # fmt: skip
    assert lues == traces.Traces()
