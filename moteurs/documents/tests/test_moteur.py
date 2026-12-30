"""Chaque lecteur sur une petite preuve fabriquée ici, puis les pièges d'une preuve hostile."""

import hashlib
import io
import json
import plistlib
import sqlite3
import struct
import tarfile
import zipfile
from datetime import UTC, datetime
from email.message import EmailMessage

import pytest
from pypdf import PdfWriter

from moteur_documents.echange import Echec
from moteur_documents.moteur import analyser

QUAND = datetime(2026, 3, 11, 10, 30, tzinfo=UTC)
FILETIME = int((QUAND.timestamp() + 11_644_473_600) * 10**7)
MOT = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
PROPRIETES = (
    '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/'
    'core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"'
    ' xmlns:dcterms="http://purl.org/dc/terms/"><dc:title>Projet</dc:title>'
    "<dc:creator>Awa</dc:creator><cp:lastModifiedBy>Moussa</cp:lastModifiedBy>"
    "<dcterms:modified>2026-03-11T10:30:00Z</dcterms:modified></cp:coreProperties>"
)


def docx(texte="Le budget secret"):
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("docProps/core.xml", PROPRIETES)
        z.writestr(
            "word/document.xml",
            f'<w:document xmlns:w="{MOT}"><w:body><w:p><w:r><w:t>{texte}</w:t></w:r></w:p>'
            "</w:body></w:document>",
        )
    return f.getvalue()


def courriel(sujet="Dossier", piece=None):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "Awa <awa@exemple.test>", "moussa@exemple.test", sujet
    m["Date"] = "Wed, 11 Mar 2026 10:30:00 +0000"
    m.set_content("Voici le lien https://partage.test/a.zip\n")
    if piece:
        m.add_attachment(piece[1], maintype="image", subtype="jpeg", filename=piece[0])
    return m.as_bytes()


@pytest.fixture
def lire(tmp_path):
    """Analyse un contenu sous un nom, et rend les constats par type."""

    def _lire(nom, contenu):
        copie = tmp_path / nom
        copie.write_bytes(contenu)
        bruts = tmp_path / "resultat" / "bruts"
        bruts.mkdir(parents=True, exist_ok=True)
        bilan = analyser(copie, bruts)
        par_type = {}
        for c in bilan.constats:
            for s in c["sources"]:
                ligne = (bruts.parent / s["fichier"]).read_text().splitlines()[s["ligne"]]
                assert json.loads(ligne) == c["donnees"]
            par_type.setdefault(c["type"], []).append(c)
        _lire.bilan, _lire.bruts = bilan, bruts
        return par_type

    return _lire


def archive(fichiers):
    """Comme celle du moteur disque : {nom: (contenu, dates et état)}."""
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w") as z:
        for nom, (contenu, disque) in fichiers.items():
            membre = zipfile.ZipInfo(nom)
            membre.comment = json.dumps(disque).encode() if disque else b""
            z.writestr(membre, contenu)
    return f.getvalue()


def test_un_courriel_et_sa_piece_jointe_deguisee(lire):
    lu = lire("lettre.eml", courriel(piece=("vacances.jpg", docx())))
    (c,), (d,) = lu["courriel"], lu["document"]
    assert (c["date"], c["type_date"]) == ("2026-03-11T10:30:00+00:00", "envoi")
    assert c["donnees"]["sujet"] == "Dossier" and "awa@exemple.test" in c["donnees"]["de"]
    assert c["donnees"]["pieces"] == "vacances.jpg"
    assert "https://partage.test/a.zip" in c["donnees"]["liens"]
    piece = d["donnees"]
    assert piece["contenu"] == "document Word" and piece["extension_trompeuse"] is True
    assert (piece["auteur"], piece["modifie_par"], piece["titre"]) == ("Awa", "Moussa", "Projet")
    assert piece["texte"] == "Le budget secret" and piece["courriel_sujet"] == "Dossier"
    assert piece["sha256"] == hashlib.sha256(docx()).hexdigest()
    # La pièce reste disponible, sous son empreinte.
    with zipfile.ZipFile(lire.bruts / "pieces-jointes.zip") as z:
        assert z.namelist() == [piece["sha256"]]
    assert "le nom cache le vrai contenu : 1" in lire.bilan.message
    assert lire.bilan.etat == "terminee"


def test_une_boite_mbox_et_un_carnet(lire):
    boite = b"".join(b"From awa Wed Mar 11 10:30:00 2026\n" + courriel(s) + b"\n" for s in "AB")
    assert [c["donnees"]["sujet"] for c in lire("Inbox", boite)["courriel"]] == ["A", "B"]
    carte = b"BEGIN:VCARD\r\nFN:Fatou\r\nTEL;TYPE=CELL:+221700000000\r\nEND:VCARD\r\n"
    (c,) = lire("c.vcf", carte)["contact"]
    assert (c["donnees"]["nom"], c["donnees"]["coordonnees"]) == ("Fatou", "+221700000000")


def test_ce_que_le_moteur_disque_a_sorti(lire):
    sid = "S-1-5-21-1-2-3-1000"
    fiche = struct.pack("<QQQ", 1, 42, FILETIME) + "C:\\Users\\awa\\a.docx".encode("utf-16-le")
    lu = lire("documents.zip", archive({
        f"volume-2048/entree-5-128-1/$Recycle.Bin/{sid}/$IABC.docx":
            (fiche.ljust(544, b"\0"), {"efface": False}),
        f"volume-2048/entree-6-128-1/$Recycle.Bin/{sid}/$RABC.docx": (docx(), {"efface": True}),
        "volume-2048/entree-cliche1-7/Users/awa/b.docx":
            (docx("Autre"), {"efface": False, "cliche_du": "2026-03-10T08:00:00+00:00"}),
    }))  # fmt: skip
    (jete,) = lu["corbeille"]
    assert (jete["date"][:19], jete["donnees"]["sid"]) == ("2026-03-11T10:30:00", sid)
    assert jete["donnees"]["chemin_origine"] == "C:\\Users\\awa\\a.docx"
    a, b = (c["donnees"] for c in lu["document"])
    assert a["efface"] is True and a["chemin_origine"] == "C:\\Users\\awa\\a.docx"
    assert (a["partition"], a["entree"]) == (2048, "6-128-1")
    assert (b["fichier"], b["cliche_du"]) == ("/Users/awa/b.docx", "2026-03-10T08:00:00+00:00")


def test_la_corbeille_de_windows_xp(lire):
    chemin = "C:\\a\\secret.doc"
    fiche = bytes(4) + chemin.encode().ljust(260, b"\0")
    fiche += struct.pack("<IIQI", 1, 2, FILETIME, 9)
    fiche += chemin.encode("utf-16-le").ljust(516, b"\0")
    info = struct.pack("<IIIII", 5, 0, 0, 800, 0) + fiche
    (c,) = lire("d.zip", archive({"volume-63/entree-9/RECYCLER/S-1-5-21-1/INFO2": (info, {})}))[
        "corbeille"
    ]
    assert c["donnees"]["chemin_origine"] == chemin and c["donnees"]["octets"] == 9
    assert c["donnees"]["contenu"] == "/RECYCLER/S-1-5-21-1/Dc1.doc"


def base(tmp_path, *ordres, nom="b.db"):
    chemin = tmp_path / nom
    with sqlite3.connect(chemin) as c:
        for ordre in ordres:
            c.execute(ordre)
    c.close()
    return chemin.read_bytes()


def test_messages_d_un_telephone_et_lignes_effacees(lire, tmp_path):
    lignes = [
        f"INSERT INTO sms VALUES ({i}, '+22170000000{i}', {int(QUAND.timestamp()) * 1000 + i},"
        f" {1 + i % 2}, 'texte du message numero {i}')" for i in range(1, 7)
    ]  # fmt: skip
    contenu = base(
        tmp_path, "PRAGMA secure_delete = OFF",
        "CREATE TABLE sms (_id INTEGER PRIMARY KEY, address TEXT, date INTEGER, type INTEGER,"
        " body TEXT)", *lignes, "DELETE FROM sms WHERE _id = 3",
    )  # fmt: skip
    messages = [c["donnees"] for c in lire("mmssms.db", contenu)["message"]]
    presents = [m for m in messages if not m.get("recupere")]
    assert len(presents) == 5 and presents[0]["sens"] == "envoyé"
    (efface,) = [m for m in messages if m.get("recupere")]
    assert efface["texte"] == "texte du message numero 3"


def test_un_historique_deja_lu_par_le_moteur_disque(lire, tmp_path):
    contenu = base(
        tmp_path, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count)",
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)",
        "INSERT INTO urls VALUES (1, 'https://a.test/', 'A', 1)",
        f"INSERT INTO visits VALUES (1, 1, {FILETIME // 10})",
    )  # fmt: skip
    nom = "volume-1/entree-{}/Users/awa/AppData/Local/Google/Chrome/User Data/Default/History"
    deux = {
        nom.format(4): (contenu, {"lu": True}),
        nom.format("cliche1-4"): (contenu, {"cliche_du": "2026-03-10T08:00:00+00:00"}),
    }
    lettre = {"volume-1/entree-9/a.eml": (courriel(), {})}
    assert "visite_web" not in lire("d.zip", archive(deux | lettre))
    (v,) = lire("History", contenu)["visite_web"]
    assert v["date"] == "2026-03-11T10:30:00+00:00" and v["donnees"]["titre"] == "A"


def test_pense_betes_et_liste_apple(lire, tmp_path):
    note = "\\id=0123abcd-0000-4000-8000-000000000000 Rappeler Moussa"
    contenu = base(tmp_path, "CREATE TABLE Note (Text TEXT)", f"INSERT INTO Note VALUES ('{note}')")
    (d,) = lire("plum.sqlite", contenu)["document"]
    assert d["donnees"]["texte"] == "Rappeler Moussa"
    (d,) = lire("a.plist", plistlib.dumps({"Compte": "awa"}, fmt=plistlib.FMT_BINARY))["document"]
    assert '"Compte": "awa"' in d["donnees"]["texte"]


def test_archives_emboitees_et_noms_pieges(lire, tmp_path):
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w:gz") as t:
        for nom in ("../../../../tmp/piege.docx", "/etc/piege.docx"):
            fiche = tarfile.TarInfo(nom)
            fiche.size = len(docx())
            t.addfile(fiche, io.BytesIO(docx()))
    lu = lire("a.zip", archive({"dedans.tar.gz": (f.getvalue(), None)}))
    noms = [d["donnees"]["fichier"] for d in lu["document"] if "piege" in d["donnees"]["fichier"]]
    assert len(noms) == 2
    assert not list(tmp_path.parent.glob("**/piege.docx"))


@pytest.mark.parametrize(("nom", "contenu"), [
    ("a.pst", b"!BDN" + b"\xff" * 5000), ("a.db", b"SQLite format 3\0" + b"\xff" * 5000),
    ("a.pdf", b"%PDF-1.7\n" + b"\xff" * 5000), ("a.msg", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" * 600),
    ("a.lnk", b"L\0\0\0\x01\x14\x02\0" + b"\xff" * 5000),
    ("a.pf", b"\x1e\0\0\0SCCA" + b"\xff" * 900),
    ("a.edb", b"\0\0\0\0\xef\xcd\xab\x89" + b"\xff" * 9000),
    ("a.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 99),
    ("a.jpg", b"\xff\xd8\xff" + b"\xff" * 5000),
])  # fmt: skip
def test_un_fichier_abime_n_arrete_pas_les_autres(lire, nom, contenu):
    lu = lire("p.zip", archive({nom: (contenu, None), "lettre.eml": (courriel(), None)}))
    assert len(lu["courriel"]) == 1


def test_rien_a_lire(lire):
    with pytest.raises(Echec, match="Rien n'a pu être lu"):
        lire("vide.zip", archive({}))


@pytest.mark.parametrize("chiffre", ["RC4-128", "AES-256"])
def test_pdf_qui_interdit_seulement_l_impression(lire, chiffre):
    """Il s'ouvre sans mot de passe ; seul le mot de passe du propriétaire est demandé."""
    pdf, f = PdfWriter(), io.BytesIO()
    pdf.add_blank_page(100, 100)
    pdf.add_metadata({"/Author": "Awa"})
    pdf.encrypt("", "proprietaire", algorithm=chiffre)
    pdf.write(f)
    ((c,),) = lire("a.pdf", f.getvalue()).values()
    assert c["donnees"]["auteur"] == "Awa"


@pytest.mark.parametrize(("efface", "etat"), [(True, "terminee"), (False, "partielle")])
def test_un_fichier_efface_abime_est_normal(tmp_path, efface, etat):
    """La place d'un fichier effacé ressert : seul un fichier encore présent et abîmé alerte."""
    copie = tmp_path / "documents.zip"
    dossier = "volume-2048/entree-"
    copie.write_bytes(archive({
        f"{dossier}5-128-1/a.docx": (docx(), {"efface": False}),
        f"{dossier}7-128-1/c.dll": (b"\x17\0\0\0SCCA" + bytes(200), {"efface": efface}),
    }))  # fmt: skip
    (tmp_path / "bruts").mkdir()
    bilan = analyser(copie, tmp_path / "bruts")
    liste = bilan.manifeste["effaces_abimes" if efface else "illisibles"]
    assert bilan.etat == etat and any("c.dll" in x for x in liste), bilan.message
    assert ("Fichiers effacés dont le contenu est abîmé" in bilan.message) is efface
