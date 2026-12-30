import hashlib
import io
import json
import struct
import uuid
import zipfile

import pytest

from moteur_sleuthkit import changements, empreintes, journaux, moteur
from moteur_sleuthkit.echange import Dossiers, parcourir

IDENTIFIANT = str(uuid.uuid4())
FAUX = """#!/bin/sh
# Remplace un outil : rend la sortie préparée pour la partition demandée.
[ "$1" != -V ] || { echo "The Sleuth Kit ver 4.15.0"; exit 0; }
outil=$(basename "$0")
debut=0
while [ $# -gt 0 ]; do [ "$1" != -o ] || debut=$2; shift; done
sortie="$(dirname "$0")/$outil-$debut"
[ -f "$sortie" ] || { echo "Cannot determine file system type" >&2; exit 1; }
cat "$sortie"
[ ! -f "$sortie.code" ] || exit "$(cat "$sortie.code")"
"""
TABLE = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000000062   0000000063   Unallocated
002:  000:000   0000000063   0000052415   0000052353   DOS FAT16 (0x04)
003:  000:001   0000052416   0000104831   0000052416   NTFS / exFAT (0x07)
"""
DISQUE = bytes(104832 * 512)
NTFS = "File System Type: NTFS\nVolume Name: SYSTEME\n"
FAT = "File System Type: FAT16\nVolume Label (Root Directory): CLE  \n"


def ligne(chemin, entree="30-128-3", mode="r/rrwxrwxrwx", dates="40|30|20|10"):
    return f"0|{chemin}|{entree}|{mode}|0|0|12|{dates}\n"


@pytest.fixture
def d(tmp_path):
    dossiers = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    for dossier in vars(dossiers).values():
        dossier.mkdir()
    return dossiers


@pytest.fixture
def analyser(d, tmp_path):
    outils = tmp_path / "outils"
    outils.mkdir()
    for nom in ("mmls", "fsstat", "fls", "icat"):
        (outils / nom).write_text(FAUX)
        (outils / nom).chmod(0o755)

    def _analyser(sorties, contenu=b"x" * 1024):
        for nom, texte in sorties.items():
            octets = texte if isinstance(texte, bytes) else texte.encode()
            (outils / nom).write_bytes(octets)
        (d.copies / "disque.dd").write_bytes(contenu)
        demande = {
            "version": 1, "fichier": "disque.dd", "sha256": hashlib.sha256(contenu).hexdigest(),
        }  # fmt: skip
        (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
        parcourir(d, moteur.SleuthKit(outils).analyser)
        resultat = d.resultats / IDENTIFIANT
        constats = resultat / "constats.jsonl"
        return (
            json.loads((resultat / "etat.json").read_text()),
            [json.loads(x) for x in constats.read_text().splitlines()] if constats.exists() else [],
        )

    return _analyser


LOGS = "/Windows/System32/winevt/Logs"


def fichiers(analyser, *lignes):
    etat, constats = analyser({"fsstat-0": NTFS, "fls-0": "".join(lignes)})
    return etat, [c for c in constats if c["type"] == "fichier_disque"]


def test_partitions_et_volumes(analyser):
    etat, constats = analyser({
        "mmls-0": TABLE, "fsstat-63": FAT, "fls-63": ligne("/a.txt"),
        "fsstat-52416": NTFS, "fls-52416": ligne("/b.txt") + ligne("/c.txt (deleted)"),
    }, DISQUE)  # fmt: skip
    assert etat["etat"] == "terminee"
    assert "Volumes lus : 2. Éléments : 3, dont 1 effacés." in etat["message"]
    assert "fuseau" in etat["message"]
    cle, disque = [c for c in constats if c["type"] == "partition"]
    assert cle["donnees"]["systeme"] == "FAT16" and cle["donnees"]["nom"] == "CLE"
    assert cle["donnees"]["octets"] == 52353 * 512 and cle["sources"][0]["ligne"] == 7
    assert disque["donnees"]["debut"] == 52416
    a, b, c = [c for c in constats if c["type"] == "fichier_disque"]
    assert a["sources"] == [{"fichier": "bruts/fichiers-63.body", "ligne": 0}]
    assert a["donnees"]["heure_locale"] and not b["donnees"]["heure_locale"]
    assert c["donnees"]["chemin"] == "/c.txt" and c["donnees"]["efface"]


@pytest.mark.parametrize(
    ("sorties", "contenu"),
    [
        ({"mmls-0": TABLE + "004:  Meta  104832  312479  207648  DOS Extended (0x05)\n",
          "fsstat-63": FAT, "fls-63": ligne("/a"), "fsstat-52416": NTFS, "fls-52416": ""}, DISQUE),
        ({"fsstat-0": NTFS + "Total Cluster Range: 0 - 6015\nTotal Range in Image: 0 - 5858\n",
          "fls-0": ligne("/a")}, b"x" * 1024),
    ],
)  # fmt: skip
def test_image_coupee(analyser, sorties, contenu):
    """The Sleuth Kit liste ce qu'il voit, sans dire qu'il manque la fin du disque."""
    etat, _ = analyser(sorties, contenu)
    assert etat["etat"] == "partielle" and "s'arrête avant la fin" in etat["message"]


def test_un_secteur_de_moins_est_normal(analyser):
    etendue = "Total Range: 0 - 12032\nTotal Range in Image: 0 - 12031\n"
    etat, _ = analyser({"fsstat-0": FAT + etendue, "fls-0": ligne("/a")})
    assert etat["etat"] == "terminee"


def _cle(*fichiers):
    """Une clé dont le nom a été écrit à la seconde 1000, comme le fait un formatage."""
    nom = ligne("/CLE   (Volume Label Entry)", "3", dates="0|1000|0|0")
    return {"fsstat-0": FAT, "fls-0": nom + "".join(fichiers)}


def test_cle_formatee(analyser):
    etat, constats = analyser(_cle(
        ligne("/$OrphanFiles/plan (deleted)", "5", "d/drwxrwxrwx", "0|0|0|500"),
        ligne("/$OrphanFiles/plan/a.doc (deleted)", "6", dates="0|9|0|500"),
        ligne("/nouveau.txt", "7", dates="0|9|0|2000"),
        ligne("/apres.txt (deleted)", "8", dates="0|9|0|2000"),
    ))  # fmt: skip
    (p,) = [c for c in constats if c["type"] == "partition"]
    assert p["date"].endswith("16:40+00:00") and p["type_date"] == "formatage"
    assert p["donnees"]["effaces_avant_formatage"] == 1 and p["donnees"]["heure_locale"]
    assert "semble avoir été formaté le 01/01/1970 à 00:16" in etat["message"]


@pytest.mark.parametrize("nom", ["/garde.txt", "/vieux.txt (deleted)"])
def test_cle_seulement_renommee(analyser, nom):
    """Changer le nom d'une clé écrit la même date, mais laisse les vieux noms dans leur dossier."""
    etat, constats = analyser(_cle(
        ligne(nom, "5", dates="0|9|0|500"),
        ligne("/$OrphanFiles/a.doc (deleted)", "6", dates="0|9|0|500"),
    ))  # fmt: skip
    (p,) = [c for c in constats if c["type"] == "partition"]
    assert p["donnees"]["effaces_avant_formatage"] == 0 and "formaté" not in etat["message"]
    assert p["date"] is None and p["donnees"]["formate_le"]


def test_dates(analyser):
    _, (f,) = fichiers(analyser, ligne("/a", dates="40|30|20|10"))
    assert f["date"] == "1970-01-01T00:00:10+00:00" and f["type_date"] == "creation"
    assert f["donnees"]["lu_le"].endswith("40+00:00")
    assert f["donnees"]["modifie_le"].endswith("30+00:00")
    assert f["donnees"]["change_le"].endswith("20+00:00")


@pytest.mark.parametrize("dates", ["0|0|0|0", "-1|-1|-1|-1", "9|999999999999999|9|0"])
def test_dates_absentes_ou_impossibles(analyser, dates):
    _, (f,) = fichiers(analyser, ligne("/a", dates=dates))
    assert f["date"] is None and f["type_date"] is None


def test_modification_dans_la_chronologie(analyser):
    _, constats = analyser({
        "fsstat-0": NTFS,
        "fls-0": ligne("/change", dates="0|30|0|10") + ligne("/jamais", dates="0|10|0|10")
        + ligne("/sans-creation", dates="0|30|0|0"),
    })  # fmt: skip
    (seule,) = [c for c in constats if c["type"] == "modification_fichier"]
    assert seule["donnees"]["chemin"] == "/change" and seule["date"].endswith("30+00:00")


def test_nom_ntfs_joint_a_son_fichier(analyser):
    _, (a, flux, seul) = fichiers(
        analyser,
        ligne("/a ($FILE_NAME) (deleted)", "30-48-2", dates="0|5|0|7"),
        ligne("/a (deleted)"),
        ligne("/a:cache (deleted)", "30-128-4"),
        ligne("/seul ($FILE_NAME)", "31-48-2"),
    )
    assert [s["ligne"] for s in a["sources"]] == [0, 1] and a["donnees"]["efface"]
    assert a["donnees"]["nom_cree_le"].endswith("07+00:00")
    assert a["donnees"]["nom_modifie_le"].endswith("05+00:00")
    assert flux["donnees"]["chemin"] == "/a:cache" and flux["donnees"]["nom_cree_le"] is None
    assert seul["donnees"]["chemin"] == "/seul" and len(seul["sources"]) == 1


def test_nom_hostile(analyser):
    _, (a, b, c) = fichiers(
        analyser,
        ligne("/a|1|r/r|0|0|0|1|1|1|1.txt"),
        ligne("/faux ($FILE_NAME)", "30-128-3"),
        ligne("/" + "x" * 50_000),
    )
    assert a["donnees"]["chemin"] == "/a|1|r/r|0|0|0|1|1|1|1.txt"
    assert b["donnees"]["chemin"] == "/faux ($FILE_NAME)"
    assert len(c["donnees"]["chemin"]) == moteur.CHEMIN_MAX


def test_entree_reutilisee_et_elements_virtuels(analyser):
    _, constats = fichiers(
        analyser, ligne("/a (deleted-realloc)"), ligne("/$MBR", "9", "v/v---------"),
        ligne("/$OrphanFiles", "10", "V/V---------"), ligne("/d (deleted)", "11", "-/drwxr-xr-x"),
    )  # fmt: skip
    assert [c["donnees"]["chemin"] for c in constats] == ["/a", "/d"]
    assert constats[0]["donnees"]["entree_reutilisee"]
    assert constats[1]["donnees"]["nature"] == "dossier"


def test_partition_illisible(analyser):
    etat, constats = analyser({"mmls-0": TABLE, "fsstat-63": FAT, "fls-63": ligne("/a")})
    assert etat["etat"] == "partielle" and "NTFS / exFAT (0x07)" in etat["message"]
    systemes = [c["donnees"]["systeme"] for c in constats if c["type"] == "partition"]
    assert systemes == ["FAT16", None]


def test_partition_sans_fichiers_attendus(analyser):
    table = TABLE.replace("NTFS / exFAT (0x07)", "Linux Swap / Solaris x86 (0x82)")
    etat, _ = analyser({"mmls-0": table, "fsstat-63": FAT, "fls-63": ligne("/a")}, DISQUE)
    assert etat["etat"] == "terminee"


def test_volume_abime(analyser):
    etat, constats = analyser({"fsstat-0": NTFS, "fls-0": ligne("/a"), "fls-0.code": "1"})
    assert etat["etat"] == "partielle" and "abîmés" in etat["message"] and len(constats) == 3


def test_rien_a_lire(analyser):
    etat, constats = analyser({})
    assert etat["etat"] == "echouee" and "E01" in etat["message"] and not constats


def test_taille_inconnue_pour_e01(analyser):
    _, constats = analyser({"fsstat-0": NTFS, "fls-0": ligne("/a")}, b"EVF\x09\r\n\xff\0")
    assert constats[0]["donnees"]["octets"] is None


def test_maximum_annonce(analyser, monkeypatch):
    monkeypatch.setattr(moteur, "CONSTATS_MAX", 2)
    etat, constats = analyser({"fsstat-0": NTFS, "fls-0": ligne("/a") * 3})
    assert etat["etat"] == "partielle" and len(constats) == 2 and "Seuls 2" in etat["message"]


def archive(*noms):
    contenu = io.BytesIO()
    with zipfile.ZipFile(contenu, "w") as z:
        for nom in noms:
            z.writestr(nom, nom)
    return contenu.getvalue()


def test_image_en_plusieurs_morceaux(analyser, d, monkeypatch):
    vus = {}
    ouvrir = moteur.SleuthKit._ouvrir

    def espion(self, copie, bruts, partition):
        vus.update({p.name: p.read_text() for p in copie.parent.iterdir()} | {"ouvert": copie.name})
        return ouvrir(self, copie, bruts, partition)

    monkeypatch.setattr(moteur.SleuthKit, "_ouvrir", espion)
    contenu = archive("DC01/disque.E02", "DC01/disque.E01", "DC01/disque.E01.txt")
    etat, _ = analyser({"fsstat-0": NTFS, "fls-0": ligne("/a")}, contenu)
    assert etat["etat"] == "terminee"
    assert vus == {
        "image.E01": "DC01/disque.E01", "image.E02": "DC01/disque.E02", "ouvert": "image.E01",
    }  # fmt: skip
    assert not (d.resultats / IDENTIFIANT / "travail").exists()


@pytest.mark.parametrize(
    ("contenu", "message"),
    [
        (archive("a.E01", "a.E03"), "manque des morceaux de l'image : .E02"),
        (archive("a.E01", "b.E02"), "plusieurs images"),
        (archive("x/a.E01", "y/a.E01"), "plusieurs images"),
        (archive("Security.evtx"), "aucune image de disque"),
        (archive("a.E01")[:-30], "abîmée"),
    ],
)
def test_archive_refusee(analyser, contenu, message):
    etat, _ = analyser({"fsstat-0": NTFS, "fls-0": ligne("/a")}, contenu)
    assert etat["etat"] == "echouee" and message in etat["message"]


def test_journaux_windows_extraits(analyser, d):
    sorties = {
        "mmls-0": TABLE, "fsstat-63": FAT, "fls-63": ligne(f"{LOGS}/Copie.evtx"),
        "fsstat-52416": NTFS, "icat-52416": "ElfFile",
        "fls-52416": ligne(f"{LOGS}/Security.evtx", "30-128-3")
        + ligne("/windows/system32/WINEVT/logs/A*b.EVTX", "31-128-1")
        + ligne(f"{LOGS}/efface.evtx (deleted)", "32-128-1")
        + ligne(f"{LOGS}/a.evtx:b.evtx", "33-128-5")
        + ligne(f"{LOGS}/sous/a.evtx", "34-128-1") + ligne("/Users/a.evtx", "35-128-1"),
    }  # fmt: skip
    etat, constats = analyser(sorties, DISQUE)
    assert etat["etat"] == "terminee" and "Journaux Windows extraits : 2." in etat["message"]
    a, b = [c for c in constats if c["type"] == "journal_windows"]
    assert a["donnees"]["chemin"] == f"{LOGS}/Security.evtx"
    assert a["donnees"]["nom"] == "volume-52416/Security.evtx"
    assert a["donnees"]["sha256"] == hashlib.sha256(b"ElfFile").hexdigest()
    assert a["sources"] == [{"fichier": "bruts/fichiers-52416.body", "ligne": 0}]
    assert b["donnees"]["nom"] == "volume-52416/A_b.EVTX"
    resultat = d.resultats / IDENTIFIANT
    archive = resultat / "bruts" / "journaux-windows.zip"
    with zipfile.ZipFile(archive) as z:
        assert z.namelist() == [a["donnees"]["nom"], b["donnees"]["nom"]]
        assert z.read(b["donnees"]["nom"]) == b"ElfFile"
    manifeste = json.loads((resultat / "manifeste.json").read_text())
    empreinte = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert manifeste["sha256_sorties"][manifeste["archive_des_journaux"]] == empreinte
    assert ["icat", "-o", "52416"] in [c["arguments"][:3] for c in manifeste["commandes"]]
    assert not (resultat / "travail").exists()


def test_journaux_web_extraits(analyser, d):
    """Sur tous les systèmes de fichiers : la plupart des serveurs web sont sous Linux."""
    ext = "File System Type: Ext4\nVolume Name: serveur\n"
    etat, constats = analyser({
        "mmls-0": TABLE, "fsstat-63": ext, "icat-63": "GET /", "fsstat-52416": NTFS,
        "icat-52416": "GET /iis",
        "fls-63": ligne("/var/log/apache2/access.log", "30")
        + ligne("/var/log/nginx/boutique.log.2.gz", "31")
        + ligne("/var/log/apache2/error.log", "32") + ligne("/var/log/auth.log", "33")
        + ligne("/var/log/apache2/access.log.1 (deleted)", "34"),
        "fls-52416": ligne("/inetpub/logs/LogFiles/W3SVC1/u_ex150902.log", "40-128-1")
        + ligne("/xampp/apache/logs/access.log", "41-128-1"),
    }, DISQUE)  # fmt: skip
    assert "Journaux de serveurs web extraits : 4." in etat["message"]
    lus = [c["donnees"] for c in constats if c["type"] == "journal_web"]
    assert [x["nom"] for x in lus] == [
        "volume-63/var_log_apache2_access.log", "volume-63/var_log_nginx_boutique.log.2.gz",
        "volume-52416/inetpub_logs_LogFiles_W3SVC1_u_ex150902.log",
        "volume-52416/xampp_apache_logs_access.log",
    ]  # fmt: skip
    with zipfile.ZipFile(d.resultats / IDENTIFIANT / "bruts" / "journaux-web.zip") as z:
        assert z.read(lus[0]["nom"]) == b"GET /" and len(z.namelist()) == 4


@pytest.mark.parametrize(
    ("chemin", "pris"),
    [
        ("/var/log/apache2/other_vhosts_access.log.10.gz", True),
        ("/var/log/httpd/ssl_access_log-20260101", True),
        ("/opt/tomcat/logs/localhost_access_log.2015-09-02.txt", True),
        ("/access.log", True), ("/srv/www/site-access.log", True),
        ("/var/log/nginx/error.log", False), ("/var/log/syslog", False),
        ("/home/a/accessoires.log", False), ("/home/a/access.logique/x", False),
        ("/Users/a/access.log:flux", False),
    ],
)  # fmt: skip
def test_noms_des_journaux_web(chemin, pris):
    assert bool(journaux.WEB.fullmatch(chemin)) is pris


def test_journal_illisible(analyser, d):
    etat, constats = analyser({"fsstat-0": NTFS, "fls-0": ligne(f"{LOGS}/Security.evtx")})
    assert etat["etat"] == "partielle" and "illisibles ou trop gros : 1." in etat["message"]
    assert not [c for c in constats if c["type"] == "journal_windows"]
    assert not (d.resultats / IDENTIFIANT / "bruts" / "journaux-windows.zip").exists()


def test_programmes_identifies(analyser, d):
    sorties = {
        "fsstat-0": NTFS, "icat-0": "MZ programme",
        "fls-0": ligne("/Windows/System32/a.EXE", "30-128-3") + ligne("/Users/b.dll", "31-128-1")
        + ligne("/Windows/System32/c.dll", "32-128-1") + ligne("/Windows/WinSxS/d.exe", "33-128-1")
        + ligne("/Users/lien.dll", "31-128-1")
        + ligne("/Users/e.exe (deleted)", "34-128-1") + ligne("/Users/f.txt", "35-128-1"),
    }  # fmt: skip
    etat, constats = analyser(sorties)
    assert etat["etat"] == "terminee" and "par leur empreinte : 2." in etat["message"]
    lus = {
        c["donnees"]["chemin"]: c
        for c in constats
        if c["type"] == "fichier_disque" and c["donnees"].get("sha256")
    }
    assert list(lus) == ["/Windows/System32/a.EXE", "/Users/b.dll", "/Users/lien.dll"]
    # Deux chemins mènent au même fichier. Hors de Windows d'abord, d'où la ligne 1 et non 0.
    a = lus["/Windows/System32/a.EXE"]
    assert a["donnees"]["sha256"] == hashlib.sha256(b"MZ programme").hexdigest()
    assert a["sources"][-1] == {"fichier": "bruts/empreintes.txt", "ligne": 1}


@pytest.mark.parametrize("contenu", [bytes(2_000_000), b""])
def test_contenu_illisible_sans_empreinte(analyser, contenu):
    """Un programme compressé par Windows 10 ne rend que des zéros."""
    sorties = {"fsstat-0": NTFS, "icat-0": contenu, "fls-0": ligne("/Users/a.exe")}
    etat, constats = analyser(sorties)
    assert etat["etat"] == "terminee" and "illisible ou compressé : 1." in etat["message"]
    assert not [c for c in constats if c["donnees"].get("sha256")]


def test_programmes_trop_nombreux(analyser, monkeypatch):
    monkeypatch.setattr(empreintes, "FICHIERS_MAX", 1)
    noms = ligne("/Windows/a.exe", "30-128-3") + ligne("/Users/b.exe", "31-128-1")
    etat, _ = analyser({"fsstat-0": NTFS, "icat-0": "MZ", "fls-0": noms})
    assert etat["etat"] == "partielle" and "faute de temps : 1." in etat["message"]


def test_archive_des_journaux_reproductible(tmp_path):
    """La plateforme reconnaît ainsi une archive déjà versée à l'affaire."""
    constat = {
        "type": "fichier_disque", "sources": [],
        "donnees": {"chemin": f"{LOGS}/a.evtx", "nature": "fichier", "efface": False,
                    "octets": 3, "entree": "30-128-1", "partition": 0},
    }  # fmt: skip

    def copier(entree, debut, cible):
        cible.write_bytes(b"abc")
        return True

    archives = []
    for essai in ("a", "b"):
        bruts = tmp_path / essai
        bruts.mkdir()
        trouve = journaux.extraire(
            journaux.GENRES[0], [constat, constat], copier, bruts, tmp_path / f"{essai}-travail"
        )
        archives.append((bruts / "journaux-windows.zip").read_bytes())
    assert archives[0] == archives[1]
    assert [c["donnees"]["nom"] for c in trouve.constats] == ["volume-0/a.evtx", "volume-0/a_.evtx"]


def changement(raisons, nom, entree="80-2", parent="5-5", date=1600482824.000005, attributs=32,
               version=2, longueur=None):  # fmt: skip
    """Un enregistrement de $J, au format de Windows."""
    taille = changements.REFERENCES[version]
    lettres = nom.encode("utf-16-le")
    debut = 8 + 2 * taille + 36
    total = (debut + len(lettres) + 7) // 8 * 8
    references = b"".join(
        (int(n) | int(suite) << 48).to_bytes(taille, "little")
        for n, suite in (x.split("-") for x in (entree, parent))
    )
    instant = round(date * 10**6) * 10 + changements.SECONDES_1601_1970 * 10**7
    return (
        struct.pack("<IHH", longueur or total, version, 0) + references
        + struct.pack("<QQIIIIHH", 0, instant, raisons, 0, 0, attributs, len(lettres), debut)
        + lettres
    ).ljust(total, b"\0")  # fmt: skip


def test_journal_des_changements(analyser):
    ferme = changements.FERMETURE
    lignes = [
        changement(0x100, "vol.zip"),
        changement(0x102, "vol.zip"),
        changement(0x102 | ferme, "vol.zip"),
        changement(0x1000, "vol.zip"),
        changement(0x2000, "a|b.zip", parent="40-1"),
        changement(0x2000 | ferme, "a|b.zip", parent="40-1"),
        changement(0x200 | ferme, "a|b.zip", parent="99-1", date=1600482825),
    ]
    etat, constats = analyser({
        "fsstat-0": NTFS, "icat-0": b"".join(lignes),
        "fls-0": ligne("/Users", "40-144-1", "d/drwxrwxrwx")
        + ligne(changements.JOURNAL, "38-128-3"),
    })  # fmt: skip
    assert etat["etat"] == "terminee" and "notés par Windows : 3." in etat["message"]
    cree, renomme, efface = [c for c in constats if c["type"] == "changement_fichier"]
    assert cree["type_date"] == "creation" and cree["date"] == "2020-09-19T02:33:44.000005+00:00"
    assert cree["donnees"]["nom"] == "vol.zip" and cree["donnees"]["dossier"] == "/"
    assert cree["sources"] == [{"fichier": "bruts/changements-0.txt", "ligne": 0}]
    assert renomme["type_date"] == "renommage" and [s["ligne"] for s in renomme["sources"]] == [
        3,
        4,
    ]
    assert renomme["donnees"]["ancien_nom"] == "vol.zip"
    assert renomme["donnees"]["nom"] == "a|b.zip" and renomme["donnees"]["dossier"] == "/Users"
    assert renomme["donnees"]["ancien_dossier"] == "/"
    assert efface["type_date"] == "effacement" and efface["donnees"]["dossier"] is None


@pytest.mark.parametrize(("contenu", "code"), [
    (b"", "0"),
    (bytes(8192), "0"),
    (changement(0x100, "a"), "1"),
    (changement(0x100, "a") + changement(0x100, "b", longueur=5000), "0"),
    (changement(0x100, "a") + changement(0x100, "nom.txt", longueur=64), "0"),
    (changement(0x100, "a") + b"\x50", "0"),
])  # fmt: skip
def test_journal_des_changements_vide_ou_abime(analyser, contenu, code):
    etat, _ = analyser({
        "fsstat-0": NTFS, "icat-0": contenu, "icat-0.code": code,
        "fls-0": ligne(changements.JOURNAL, "38-128-3"),
    })  # fmt: skip
    assert etat["etat"] == "partielle" and "journal des changements" in etat["message"]


def test_dossier_dont_le_numero_a_resservi(analyser):
    lignes = [
        changement(0x100, "ancien.txt", entree="80-1", parent="40-1"),
        changement(0x200, "temporaire", entree="41-7", parent="5-5", attributs=16),
        changement(0x100, "nouveau.txt", entree="81-1", parent="40-2"),
        changement(0x100, "perdu.txt", entree="82-1", parent="41-7"),
    ]
    _, constats = analyser({
        "fsstat-0": NTFS, "icat-0": b"".join(lignes),
        "fls-0": ligne("/Users", "40-144-1", "d/drwxrwxrwx")
        + ligne("/Autre", "41-144-1", "d/drwxrwxrwx")
        + ligne(changements.JOURNAL, "38-128-3"),
    })  # fmt: skip
    dossiers = {
        c["donnees"]["nom"]: c["donnees"]["dossier"]
        for c in constats if c["type"] == "changement_fichier"
    }  # fmt: skip
    assert dossiers == {
        "ancien.txt": None, "temporaire": "/", "nouveau.txt": "/Users", "perdu.txt": None,
    }  # fmt: skip


def test_transcription_des_deux_versions(tmp_path):
    """Un enregistrement abîmé fait perdre la fin de sa page, pas la suite du journal."""
    sans_nom = struct.pack("<IHH", 64, 4, 0).ljust(64, b"\1")
    page = changement(0x100, "é\n.txt") + sans_nom + changement(0x200, "b", version=3)
    brut, texte = tmp_path / "J", tmp_path / "J.txt"
    brut.write_bytes(bytes(8192) + page.ljust(4096, b"\0") + changement(0x100, "c"))
    assert changements.transcrire(brut, texte)
    lignes = texte.read_text().splitlines()
    assert lignes[0] == "2.0|72|80-2|5-5|0|1600482824.5000|256|0|0|32|é^.txt"
    assert [x.split("|")[0] for x in lignes] == ["2.0", "3.0", "2.0"]
    assert lignes[1].split("|")[2:4] == ["80-2", "5-5"]
    brut.write_bytes((b"\xff" * 200).ljust(4096, b"\0") + changement(0x100, "c"))
    assert not changements.transcrire(brut, texte)
    assert texte.read_text().endswith("|c\n")


def test_les_noms_frequents_ne_cachent_pas_les_rares(analyser, monkeypatch):
    monkeypatch.setattr(moteur, "CONSTATS_MAX", 8)
    frequents = [
        changement(0x100, "store.db", entree=f"{n}-1", date=1600482824 + n) for n in range(100, 150)
    ]
    etat, constats = analyser({
        "fsstat-0": NTFS, "icat-0": b"".join([changement(0x100, "vol.zip"), *frequents]),
        "fls-0": ligne(changements.JOURNAL, "38-128-3"),
    })  # fmt: skip
    assert etat["etat"] == "terminee"
    assert "notés par Windows : 51. 5 sont ici" in etat["message"]
    lus = [c for c in constats if c["type"] == "changement_fichier"]
    assert [c["donnees"]["entree"] for c in lus] == ["80-2", "146-1", "147-1", "148-1", "149-1"]
    assert len(constats) == 8


TACHE = "/Windows/System32/Tasks/Copie"


def test_taches_et_historique(analyser, d):
    tache = "<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task>"
    sorties = {"fsstat-0": NTFS, "fls-0": ligne(TACHE), "icat-0": tache}
    etat, constats = analyser(sorties)
    assert etat["etat"] == "terminee"
    assert "Tâches planifiées lues : 1. Historiques web lus : 0." in etat["message"]
    (lue,) = [c for c in constats if c["type"] == "tache_planifiee"]
    assert lue["donnees"]["commande"] == "a.exe"
    manifeste = json.loads((d.resultats / IDENTIFIANT / "manifeste.json").read_text())
    assert manifeste["archive_des_traces"] in manifeste["sha256_sorties"]


def test_tache_abimee(analyser):
    etat, _ = analyser({"fsstat-0": NTFS, "fls-0": ligne(TACHE), "icat-0": "abîmé"})
    assert etat["etat"] == "partielle"
    assert "illisibles ou lus en partie : 1 (Copie)." in etat["message"]
