import json
import zipfile

import pytest

from moteur_sleuthkit import documents


@pytest.mark.parametrize(
    ("chemin", "avec_systeme", "rang"),
    [
        ("/Users/awa/AppData/Roaming/Microsoft/Windows/Recent/plan.lnk", True, 0),
        ("/$Recycle.Bin/S-1-5-21/$IABCDEF.docx", True, 0),
        ("/RECYCLER/S-1-5-21/INFO2", True, 0),
        ("/Users/awa/AppData/Local/Microsoft/Outlook/awa.ost", True, 1),
        ("/home/awa/Maildir/cur/1.eml:2,S", True, 1),
        ("/data/data/com.android.providers.telephony/databases/mmssms.db", True, 2),
        ("/data/data/com.android.providers.telephony/databases/mmssms.db-wal", True, 2),
        ("/Users/awa/Documents/plan.docx", True, 4),
        ("/Users/awa/Documents/film.mkv", True, 5),
        ("/Users/awa/AppData/Local/Temp/x.docx", True, None),
        ("/Windows/System32/licence.rtf", True, None),
        # Sur une clé USB, un dossier « Windows » est un dossier comme un autre.
        ("/Windows/plan.docx", False, 4),
        ("/$MFT", True, None),
        ("/pagefile.sys", True, None),
    ],
)
def test_interet(chemin, avec_systeme, rang):
    assert documents.interet(chemin, avec_systeme) == rang


def fiche(chemin, entree, octets, efface=False, **plus):
    d = {
        "chemin": chemin, "entree": entree, "octets": octets, "efface": efface, "partition": 0,
        "nature": "fichier", "entree_reutilisee": False, "cree_le": None, "modifie_le": "2024",
    }  # fmt: skip
    return {"type": "fichier_disque", "date": None, "type_date": None, "sources": [],
            "donnees": d | plus}  # fmt: skip


def test_archive(tmp_path):
    contenus = {
        "30-128-1": b"present", "31-128-1": b"effa", "32-128-1": bytes(9), "33-128-1": b"cou",
        "cliche1-34": b"ancien",
    }  # fmt: skip
    fichiers = [
        fiche("/../a:b.txt", "30-128-1", 7),
        # Effacé et en partie recouvert : le début sert encore.
        fiche("/plan.docx", "31-128-1", 8, efface=True),
        fiche("/vide.docx", "32-128-1", 9, efface=True),
        fiche("/abime.docx", "33-128-1", 8),
        fiche("/ancien.docx", "cliche1-34", 6, efface=True, cliche_du="2024-01-01"),
        fiche("/reutilise.docx", "35-128-1", 6, entree_reutilisee=True),
    ]
    (tmp_path / "bruts").mkdir()

    def copier(entree, debut, cible):
        cible.write_bytes(contenus[entree])
        return entree not in ("31-128-1", "33-128-1")

    lu = documents.extraire(lambda: fichiers, copier, tmp_path / "bruts", tmp_path / "travail")
    assert (len(lu.constats), lu.illisibles, lu.restants) == (3, 2, 0)
    with zipfile.ZipFile(tmp_path / "bruts" / documents.ARCHIVE) as z:
        assert {n: z.read(n) for n in z.namelist()} == {
            "volume-0/entree-30-128-1/_/a_b.txt": b"present",
            "volume-0/entree-31-128-1/plan.docx": b"effa",
            "volume-0/entree-cliche1-34/ancien.docx": b"ancien",
        }
        dates = [json.loads(m.comment) for m in z.infolist()]
    assert [(d["efface"], d["cliche_du"]) for d in dates] == [
        (False, None), (True, None), (True, "2024-01-01"),
    ]  # fmt: skip


def test_fichier_trop_gros_annonce(tmp_path, monkeypatch):
    monkeypatch.setattr(documents, "FICHIER_MAX", 5)
    (tmp_path / "bruts").mkdir()
    lu = documents.extraire(
        lambda: [fiche("/a.docx", "30-128-1", 7)], None, tmp_path / "bruts", tmp_path / "travail"
    )
    assert lu.restants == 1 and not lu.constats


def test_place_manquante_annoncee(tmp_path, monkeypatch):
    """Rien ne disparaît en silence : l'analyse est dite partielle et se relance."""
    monkeypatch.setattr(documents.shutil, "disk_usage", lambda _: Place(documents.RESERVE + 10))
    copies = []

    def copier(entree, debut, cible):
        copies.append(entree)
        cible.write_bytes(b"court")
        return True

    fichiers = [fiche("/court.docx", "30-128-1", 5), fiche("/long.docx", "31-128-1", 6)]
    lu = documents.extraire(lambda: fichiers, copier, tmp_path, tmp_path / "travail")
    assert (copies, lu.sans_place, lu.restants) == (["30-128-1"], 1, 0)


class Place:
    def __init__(self, libre):
        self.free = libre
