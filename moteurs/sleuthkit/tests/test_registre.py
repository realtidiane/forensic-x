import codecs
import json
import struct
import uuid

import pytest
from ruches import (
    BINAIRE,
    DWORD,
    MULTI,
    SZ,
    arbre,
    compte,
    compteur,
    filetime,
    journal,
    ruche,
    texte,
    unir,
)
from test_traces import fichier

from moteur_sleuthkit import registre

CONFIG = "/Windows/System32/config"
COMPTE = "/Users/awa/NTUSER.DAT"
CLE = "2024-02-06T20:06:40+00:00"  # Date des clés fabriquées.
LANCE, LANCE_LE = filetime(1_707_249_600), "2024-02-06T20:00:00+00:00"


@pytest.fixture
def lire(tmp_path):
    def _lire(contenus: dict[str, bytes]):
        entrees = {f"{30 + i}-128-3": c for i, c in enumerate(contenus.values())}

        def copier(entree, debut, cible):
            cible.write_bytes(entrees[entree])
            return True

        (tmp_path / "bruts").mkdir()
        fichiers = [
            fichier(chemin, entree, octets=len(entrees[entree]))
            for chemin, entree in zip(contenus, entrees, strict=True)
        ]
        lu = registre.lire(fichiers, copier, tmp_path / "bruts", tmp_path / "travail")
        assert not list((tmp_path / "travail").iterdir())
        return lu

    return _lire


def de_type(lu, genre):
    return [c for c in lu.constats if c["type"] == genre]


@pytest.mark.parametrize(
    "octets, attendu",
    [("", 0x30ED35C100CD3C7D), ("af", 0x48E73FC77D75DDC1), ("8642dc59", 0x7008F2E87E9CF556)],
)
def test_marvin32(octets, attendu):
    # Valeurs publiées avec les essais de .NET, pour leur graine.
    assert registre.marvin32(bytes.fromhex(octets), 0x4FB61A001BDBCC) == attendu


def test_demarrages_et_reglages(lire, tmp_path):
    version = r"Microsoft\Windows NT\CurrentVersion"
    contenu = unir(
        arbre(version, {
            "ProductName": (SZ, texte("Windows Server 2022")), "UBR": (DWORD, b"\x57\2\0\0"),
            "CurrentBuildNumber": (SZ, texte("20348")),
            "InstallDate": (DWORD, struct.pack("<I", 1_600_000_000)),
        }),
        arbre(r"Microsoft\Windows\CurrentVersion\Run", {"Outil": (SZ, texte(r"C:\outil.exe -x"))}),
        arbre(r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce", {"B": (SZ, texte("b"))}),
        arbre(version + r"\Winlogon", {
            "Shell": (SZ, texte("explorer.exe")),
            "Userinit": (SZ, texte(r"C:\Windows\system32\userinit.exe,C:\mal.exe")),
        }),
        arbre(version + r"\Image File Execution Options\sethc.exe", {
            "Debugger": (SZ, texte("cmd.exe")),
        }),
    )  # fmt: skip
    lu = lire({f"{CONFIG}/SOFTWARE": ruche(contenu)})
    assert (lu.illisibles, lu.en_retard) == ([], [])
    reglages = {c["donnees"]["nom"]: c for c in de_type(lu, "reglage_windows")}
    assert reglages["Version de Windows"]["donnees"]["valeur"] == (
        "Windows Server 2022 build 20348.599"
    )
    assert reglages["Installation de Windows"]["date"] == "2020-09-13T12:26:40+00:00"
    demarrages = de_type(lu, "demarrage_automatique")
    assert [(c["donnees"]["nom"], c["donnees"]["commande"]) for c in demarrages] == [
        ("Outil", r"C:\outil.exe -x"), ("B", "b"),
        ("Userinit", r"C:\Windows\system32\userinit.exe,C:\mal.exe"),
        ("À la place de sethc.exe", "cmd.exe"),
    ]  # fmt: skip
    assert (demarrages[0]["date"], demarrages[0]["type_date"]) == (CLE, "modification")
    # Chaque constat renvoie à la clé transcrite.
    lignes = (tmp_path / "bruts/registre.txt").read_text().splitlines()
    cle = json.loads(lignes[demarrages[0]["sources"][0]["ligne"]])
    assert cle["valeurs"] == {"Outil": r"C:\outil.exe -x"}
    assert cle["cle"].endswith(r"CurrentVersion\Run")


def cache(*programmes: tuple[str, bytes]) -> bytes:
    octets = struct.pack("<I", 0x34).ljust(0x34, b"\0")
    for programme, date in programmes:
        lettres = programme.encode("utf-16-le")
        corps = struct.pack("<H", len(lettres)) + lettres + date + struct.pack("<I", 0)
        octets += b"10ts" + struct.pack("<2I", 0, len(corps)) + corps
    return octets


def test_system(lire):
    sid = "S-1-5-21-1-2-3-1001"
    usb = r"ControlSet002\Enum\USBSTOR\Disk&Ven_X\0123456789&0"
    proprietes = usb + r"\Properties\{83da6326-97a6-4088-9453-a1923f573b29}"
    contenu = unir(
        {"Select": {"Current": (DWORD, b"\2\0\0\0")}},
        arbre(r"ControlSet001\Services\Ancien", {"ImagePath": (SZ, texte("ancien.exe"))}),
        arbre(r"ControlSet002\Control\TimeZoneInformation", {
            "ActiveTimeBias": (DWORD, struct.pack("<i", -330)),
        }),
        arbre(r"ControlSet002\Services", {
            "A": {"ImagePath": (SZ, texte(r"%SystemRoot%\System32\svchost.exe -k x")),
                  "Parameters": {"ServiceDll": (SZ, texte(r"%SystemRoot%\System32\a.dll"))}},
            "Z": {"ImagePath": (SZ, texte(r"C:\Users\Public\z.exe")), "Start": (DWORD, b"\2\0\0\0"),
                  "Type": (DWORD, b"\x10\0\0\0"), "ObjectName": (SZ, texte("LocalSystem"))},
            "Vide": {},
            "bam": {"State": {"UserSettings": {sid: {
                r"\Device\HarddiskVolume2\z.exe": (BINAIRE, LANCE + bytes(16)),
                "Version": (DWORD, b"\1\0\0\0"),
            }}}},
        }),
        arbre(r"ControlSet002\Control\Session Manager\AppCompatCache", {
            "AppCompatCache": (BINAIRE, cache((r"C:\z.exe", LANCE), ("0\tpaquet", LANCE))),
        }),
        arbre(usb, {"FriendlyName": (SZ, texte("Clé d'essai"))}),
        arbre(proprietes + r"\0064", {"": (BINAIRE, LANCE)}),
    )  # fmt: skip
    profils = r"Microsoft\Windows NT\CurrentVersion\ProfileList" + "\\" + sid
    # L'ordre du disque n'est pas celui de la lecture : les comptes viennent de SOFTWARE.
    lu = lire({
        f"{CONFIG}/SYSTEM": ruche(contenu),
        f"{CONFIG}/SOFTWARE": ruche(arbre(profils, {
            "ProfileImagePath": (SZ, texte(r"C:\Users\awa")),
        })),
    })  # fmt: skip
    assert lu.illisibles == []
    (decalage,) = de_type(lu, "reglage_windows")
    assert decalage["donnees"]["valeur"] == "UTC+05:30"
    z, a = (c["donnees"] for c in de_type(lu, "service_windows"))
    assert (z["nom"], z["demarrage"], z["compte"], z["pilote"]) == (
        "Z", "automatique", "LocalSystem", False,
    )  # fmt: skip
    assert a["bibliotheque"] == r"%SystemRoot%\System32\a.dll"
    bam, shim = de_type(lu, "execution_programme")
    assert (bam["date"], bam["type_date"], bam["donnees"]["utilisateur"]) == (
        LANCE_LE, "execution", "awa",
    )  # fmt: skip
    # Windows y note la date du fichier, pas celle d'un lancement.
    assert (shim["donnees"]["programme"], shim["type_date"]) == (r"C:\z.exe", "modification")
    (cle,) = de_type(lu, "peripherique_usb")
    assert (cle["donnees"]["nom"], cle["date"], cle["donnees"]["numero_fiable"]) == (
        "Clé d'essai", LANCE_LE, True,
    )  # fmt: skip


def test_comptes_sans_empreinte(lire, tmp_path):
    contenu = compte("support", LANCE, desactive=True)
    contenu["SAM"]["Domains"]["Account"]["Users"]["000003E9"]["V"] = (BINAIRE, b"SECRET!!")
    (lu,) = lire({f"{CONFIG}/SAM": ruche(contenu)}).constats
    d = lu["donnees"]
    assert (d["nom"], d["numero"], d["administrateur"], d["desactive"], d["connexions"]) == (
        "support", 1001, True, True, 5,
    )  # fmt: skip
    assert (d["derniere_connexion"], d["dernier_echec"], lu["date"]) == (LANCE_LE, None, CLE)
    transcription = (tmp_path / "bruts/registre.txt").read_text()
    assert b"SECRET!!".hex() not in transcription and "non recopié" in transcription


def test_compte_utilisateur(lire):
    explorateur = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
    programme = codecs.encode(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe", "rot13")
    contenu = unir(
        arbre(explorateur + r"\UserAssist\{X}\Count", {programme: compteur(3, LANCE)}),
        arbre(explorateur + r"\RunMRU", {
            "MRUList": (SZ, texte("ba")), "a": (SZ, texte("cmd\\1")),
            "b": (SZ, texte("mstsc\\1")),
        }),
        arbre(r"Software\Microsoft\Terminal Server Client\Servers\10.0.0.5", {
            "UsernameHint": (SZ, texte("admin")),
        }),
        arbre(r"Software\Sysinternals\PsExec", {"EulaAccepted": (DWORD, b"\1\0\0\0")}),
    )  # fmt: skip
    lu = lire({COMPTE: ruche(contenu)})
    (lance,) = de_type(lu, "execution_programme")
    assert lance["date"] == LANCE_LE
    d = lance["donnees"]
    assert (d["programme"], d["nombre"], d["utilisateur"]) == (
        r"C:\Windows\System32\cmd.exe", 3, "awa",
    )  # fmt: skip
    # Windows ne date que la dernière saisie d'une liste.
    assert [(c["donnees"]["valeur"], c["date"]) for c in de_type(lu, "saisie_windows")] == [
        ("mstsc", CLE), ("cmd", None), ("10.0.0.5 (compte admin)", CLE), ("PsExec", CLE),
    ]  # fmt: skip


def test_amcache(lire):
    contenu = arbre(r"Root\InventoryApplicationFile\z.exe|1", {
        "LowerCaseLongPath": (SZ, texte(r"c:\z.exe")), "FileId": (SZ, texte("0000" + "ab" * 20)),
        "Size": (DWORD, b"\0\1\0\0"),
    })  # fmt: skip
    (vu,) = lire({"/Windows/AppCompat/Programs/Amcache.hve": ruche(contenu)}).constats
    d = vu["donnees"]
    assert (d["programme"], d["sha1"], d["octets"]) == (r"c:\z.exe", "ab" * 20, 256)
    assert vu["type_date"] == "inventaire"


def lance(commande: str) -> dict:
    cle = r"Software\Microsoft\Windows\CurrentVersion\Run"
    return arbre(cle, {"Outil": (SZ, texte(commande))})


def test_derniers_changements_repris(lire):
    neuve = ruche(lance("neuf.exe"))
    lu = lire({
        COMPTE: ruche(lance("vieux.exe"), numeros=(9, 8)),
        f"{COMPTE}.LOG1": journal(ruche(lance("moyen.exe")), 8),
        f"{COMPTE}.LOG2": journal(neuve, 9),
    })  # fmt: skip
    assert lu.constats[0]["donnees"]["commande"] == "neuf.exe"
    assert lu.en_retard == []


@pytest.mark.parametrize("numero, place", [(5, None), (8, 1500), (8, 520)])
def test_journal_ancien_ou_falsifie(lire, numero, place):
    faux = bytearray(journal(ruche(lance("faux!.exe")), numero))
    if place:
        faux[place] ^= 1
    vieille = ruche(lance("vieux.exe"), numeros=(9, 8))
    lu = lire({COMPTE: vieille, f"{COMPTE}.LOG1": bytes(faux)})
    assert lu.constats[0]["donnees"]["commande"] == "vieux.exe"
    assert lu.en_retard == [COMPTE]


@pytest.mark.parametrize("contenu", [b"abime" * 200, b"regf" + bytes(5000), ruche({})[:4200]])
def test_ruche_abimee(lire, contenu):
    lu = lire({COMPTE: contenu, f"{CONFIG}/SOFTWARE": ruche(arbre("Microsoft", {}))})
    assert lu.illisibles == [COMPTE]


def test_ruches_ecartees(lire):
    lu = lire({"/Windows/System32/config/RegBack/SAM": b"x", "/Users/awa/ntuser.ini": b"x"})
    assert (lu.constats, lu.illisibles) == ([], [])


def test_liste_de_textes(lire):
    adresses = arbre(r"ControlSet001\Services\Tcpip\Parameters\Interfaces\{A}", {
        "IPAddress": (MULTI, texte("10.0.0.1\x0010.0.0.2\0")),
    })  # fmt: skip
    (c,) = lire({f"{CONFIG}/SYSTEM": ruche(adresses)}).constats
    assert c["donnees"]["valeur"] == "10.0.0.1\n10.0.0.2"


def test_nom_piege(lire):
    """Une moitié de caractère dans un nom ne doit pas arrêter l'analyse de tout le disque."""
    serveurs = r"Software\Microsoft\Terminal Server Client\Servers\ABCDEFGH"
    octets = bytearray(ruche(arbre(serveurs, {"UsernameHint": (SZ, texte("x"))})))
    nom = octets.index(b"ABCDEFGH")
    octets[nom : nom + 8] = b"A\0B\0\x00\xd8C\0"
    # Sans ce drapeau, le nom de la clé se lit en UTF-16.
    struct.pack_into("<H", octets, octets.rindex(b"nk", 0, nom) + 2, 0)
    (c,) = lire({COMPTE: bytes(octets)}).constats
    assert c["donnees"]["valeur"] == "AB?C (compte x)"


def element(contenu: bytes) -> bytes:
    """Un élément de l'Explorateur : sa taille, puis son contenu."""
    return struct.pack("<H", len(contenu) + 2) + contenu


def liste_de(*elements: bytes) -> tuple[int, bytes]:
    return BINAIRE, b"".join(map(element, elements)) + b"\0\0"


def dossier(nom: str) -> bytes:
    # Sans date ni nom long : l'élément d'un dossier de clé USB formatée en FAT.
    return b"\x31\0" + bytes(8) + struct.pack("<H", 16) + nom.encode() + b"\0" * (2 - len(nom) % 2)


ORDINATEUR = b"\x1f\x50" + uuid.UUID("20d04fe0-3aea-1069-a2d8-08002b30309d").bytes_le
CLE_USB = b"\x2fE:\\".ljust(23, b"\0")


def test_dossiers_recherches_et_programmes(lire):
    explorateur = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
    contenu = unir(
        arbre(r"Software\Microsoft\Windows\Shell\BagMRU", {
            "MRUListEx": (BINAIRE, struct.pack("<2I", 0, 0xFFFFFFFF)), "0=": liste_de(ORDINATEUR),
            "NodeSlot": (DWORD, b"\1\0\0\0"),
        }),
        arbre(r"Software\Microsoft\Windows\Shell\BagMRU\0", {
            "MRUListEx": (BINAIRE, struct.pack("<2I", 0, 0xFFFFFFFF)), "0=": liste_de(CLE_USB),
        }),
        arbre(r"Software\Microsoft\Windows\Shell\BagMRU\0\0", {
            "MRUListEx": (BINAIRE, struct.pack("<3I", 1, 0, 0xFFFFFFFF)),
            "0": liste_de(dossier("ancien")), "1": liste_de(dossier("secret")),
        }),
        arbre(explorateur + r"\WordWheelQuery", {
            "MRUListEx": (BINAIRE, struct.pack("<3I", 1, 0, 0xFFFFFFFF)),
            "0": (BINAIRE, texte("paie")), "1": (BINAIRE, texte("secret")),
        }),
        arbre(explorateur + r"\MountPoints2\##10.0.0.9#partage", {}),
        arbre(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Gomme", {
            "DisplayName": (SZ, texte("Gomme 6")), "InstallDate": (SZ, texte("20240206")),
        }),
        # Un élément abîmé ne doit pas arrêter la lecture.
        arbre(explorateur + r"\ComDlg32\OpenSavePidlMRU\docx", {
            "MRUListEx": (BINAIRE, struct.pack("<2I", 0, 0xFFFFFFFF)),
            "0": (BINAIRE, b"\xff\xff\x31"),
        }),
    )  # fmt: skip
    lu = lire({COMPTE: ruche(contenu)})
    assert {(c["donnees"]["cible"], c["date"]) for c in de_type(lu, "fichier_ouvert")} == {
        ("E:", CLE), (r"E:\secret", CLE), (r"E:\ancien", None),
    }  # fmt: skip
    assert [(c["donnees"]["valeur"], c["date"]) for c in de_type(lu, "saisie_windows")] == [
        ("secret", CLE), ("paie", None), (r"\\10.0.0.9\partage", CLE),
    ]  # fmt: skip
    (gomme,) = de_type(lu, "programme_installe")
    assert (gomme["donnees"]["nom"], gomme["donnees"]["installe_le"]) == ("Gomme 6", "2024-02-06")
