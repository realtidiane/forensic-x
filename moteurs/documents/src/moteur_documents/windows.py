"""Traces que Windows laisse à chaque utilisateur : raccourcis, listes de raccourcis, corbeille,
prefetch et index de recherche."""

import contextlib
import itertools
import re
import struct
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from .courriels import filetime
from .lu import Illisible, Sortie, iso
from .texte import propre

LNK = b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46"
SUPPORTS = {
    2: "support amovible", 3: "disque fixe", 4: "partage réseau", 5: "CD ou DVD",
    6: "disque en mémoire",
}  # fmt: skip
# Les programmes les plus courants, par leur identifiant de liste de raccourcis.
PROGRAMMES = {
    "1b4dd67f29cb1962": "Explorateur Windows", "f01b4d95cf55d32a": "Explorateur Windows",
    "5f7b5f1e01b83767": "Accès rapide", "7e4dca80246863e3": "Panneau de configuration",
    "9b9cdc69c1c24e2b": "Bloc-notes", "28c8b86deab549a1": "Internet Explorer",
    "5d696d521de238c3": "Chrome", "69bacc0499d41c4": "Excel", "b8ab77100df80ab2": "Excel",
    "a7bd71699cd38d1c": "Word", "adecfb853d77462a": "Word", "44a3621b32122d64": "Word",
    "47bb2136fda3f1ed": "Word", "9c7cc110ff56d1bd": "PowerPoint",
    "f5ac5390b9115fdb": "PowerPoint", "d64d36b238c843a3": "PowerPoint",
    "4cc9bcff1a772a63": "PowerPoint",
    "be71009ff8bb02a2": "Outlook", "23646679aaccfae0": "Acrobat Reader",
    "e36bfc8972e5ab1d": "Visionneuse XPS", "b74736c2bd8cc8a5": "WinZip",
    "290532160612e071": "WinRAR", "918e0ecb43d17e23": "Bloc-notes",
    "12dc1ea8e34b5a6": "Paint", "7494a606a9eef18e": "Crypto Obfuscator",
    "bc0c37e84e063727": "Invite de commandes", "1bc392b8e104a00e": "Bureau à distance",
    "ccc0fa1b9f86f7b3": "CCleaner", "337ed59af273c758": "Pense-bêtes",
}  # fmt: skip


def _utc(d: datetime | None) -> datetime | None:
    if not d or d.year < 1971:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _essayer(objet: object, nom: str) -> object:
    with contextlib.suppress(OSError, ValueError, OverflowError, MemoryError, AttributeError):
        return getattr(objet, nom)
    return None


def _par_coquille(octets: bytes | None) -> str | None:
    """Le chemin d'un élément de l'Explorateur, quand le raccourci ne l'écrit pas en clair."""
    import pyfwsi

    if not octets:
        return None
    liste = pyfwsi.item_list()
    try:
        liste.copy_from_byte_stream(octets)
        morceaux = [nommer(x) for x in liste.items]
    except OSError:
        return None
    return joindre(morceaux)


def nommer(element: object) -> str | None:
    """Le nom long d'un élément de l'Explorateur."""
    for bloc in _essayer(element, "extension_blocks") or ():
        if long := _essayer(bloc, "long_name"):
            return long
    return _essayer(element, "name") or _essayer(element, "location")


def joindre(morceaux: list[str | None]) -> str | None:
    texte = ""
    for x in morceaux:
        if x:
            texte += x if not texte or texte.endswith("\\") else "\\" + x
    return texte or None


def _raccourci(octets: bytes) -> dict | None:
    import io

    import pylnk

    lnk = pylnk.file()
    try:
        lnk.open_file_object(io.BytesIO(octets))
    except OSError:
        return None
    cible = _essayer(lnk, "local_path") or _essayer(lnk, "network_path")
    if not cible:
        cible = _par_coquille(_essayer(lnk, "link_target_identifier_data"))
    cible = cible or _essayer(lnk, "environment_variables_location")
    if not cible:
        return None
    serie = _essayer(lnk, "drive_serial_number")
    arguments = _essayer(lnk, "command_line_arguments")
    return {
        "cible": propre(cible), "arguments": propre(arguments),
        "support": SUPPORTS.get(_essayer(lnk, "drive_type"))
        or ("partage réseau" if cible.startswith("\\\\") else None),
        "volume": propre(_essayer(lnk, "volume_label")),
        "serie_du_volume": f"{serie >> 16:04X}-{serie & 0xFFFF:04X}" if serie else None,
        "octets": _essayer(lnk, "file_size") or None,
        "cible_creee_le": iso(_utc(_essayer(lnk, "file_creation_time"))),
        "cible_modifiee_le": iso(_utc(_essayer(lnk, "file_modification_time"))),
        "ordinateur": propre(_essayer(lnk, "machine_identifier")),
    }  # fmt: skip


def _rendre(sortie: Sortie, lu: dict, source: str, programme: str | None, quand: datetime | None,
            ouvertures: int | None = None) -> None:  # fmt: skip
    sortie.constat(
        "fichier_ouvert", quand, "ouverture",
        lu | {"source": source, "programme": programme, "ouvertures": ouvertures,
              "utilisateur": sortie.element.utilisateur()} | sortie.element.place(),
    )  # fmt: skip


def lire_lnk(chemin: Path, sortie: Sortie) -> None:
    if chemin.stat().st_size > 4 * 1024**2:
        raise Illisible("raccourci trop gros")
    lu = _raccourci(chemin.read_bytes())
    if not lu:
        # Un raccourci vers une recherche ou un dossier de Windows : il n'est pas abîmé.
        return
    nom = sortie.element.nom.lower()
    recent = "/recent/" in nom
    # Windows réécrit le raccourci d'un document récent à chaque ouverture.
    quand = _utc(sortie.element.modifie())
    _rendre(sortie, lu | {"premiere_ouverture": iso(_utc(sortie.element.cree())) if recent
                          else None},
            "document récent" if recent else "raccourci", None,
            quand if recent else None)  # fmt: skip


def _programme(nom: str) -> str:
    code = re.split(r"[\\/]", nom)[-1].partition(".")[0].lower()
    return PROGRAMMES.get(code, f"programme {code}")


def liste_automatique(chemin: Path, sortie: Sortie) -> None:
    """`automaticDestinations-ms` : un fichier composé, un raccourci par flux, et leurs dates."""
    import olefile

    with olefile.OleFileIO(chemin) as o:
        dates = {}
        if o.exists("DestList"):
            dates = dict(_dates(o.openstream("DestList").read(16 * 1024**2)))
        for flux, *reste in o.listdir()[:5000]:
            if reste or flux == "DestList":
                continue
            lu = _raccourci(o.openstream(flux).read(4 * 1024**2))
            numero = int(flux, 16) if re.fullmatch(r"[0-9a-fA-F]{1,8}", flux) else None
            quand, cible, nombre = dates.get(numero, (None, None, None))
            lu = lu or ({"cible": propre(cible)} if cible else None)
            if lu:
                _rendre(sortie, lu, "liste de raccourcis", _programme(sortie.element.nom), quand,
                        nombre)  # fmt: skip


def _dates(d: bytes) -> Iterator[tuple[int, tuple]]:
    if len(d) < 32:
        return
    version = struct.unpack_from("<I", d)[0]
    ou = 32
    while ou + 114 <= len(d):
        numero = struct.unpack_from("<I", d, ou + 88)[0]
        quand = filetime(struct.unpack_from("<Q", d, ou + 100)[0])
        if version == 1:
            taille, debut, nombre = struct.unpack_from("<H", d, ou + 112)[0], ou + 114, None
            fin = debut + 2 * taille
        else:
            if ou + 130 > len(d):
                return
            nombre = struct.unpack_from("<I", d, ou + 116)[0]
            taille, debut = struct.unpack_from("<H", d, ou + 128)[0], ou + 130
            fin = debut + 2 * taille
        cible = d[debut:fin].decode("utf-16-le", "replace")
        yield numero, (_utc(quand), cible, nombre)
        ou = fin + (0 if version == 1 else 4)


def liste_epinglee(chemin: Path, sortie: Sortie) -> None:
    """`customDestinations-ms` : des raccourcis à la suite, sans date d'ouverture."""
    d = chemin.open("rb").read(16 * 1024**2)
    debuts = [m.start() for m in re.finditer(re.escape(LNK), d)][:2000]
    for debut, fin in itertools.pairwise([*debuts, len(d)]):
        if lu := _raccourci(d[debut:fin]):
            _rendre(sortie, lu, "liste de raccourcis du programme",
                    _programme(sortie.element.nom), None)  # fmt: skip


def corbeille(chemin: Path, sortie: Sortie) -> bool:
    """Un fichier `$I` : le nom, la taille et la date d'effacement d'un fichier de la corbeille."""
    d = chemin.open("rb").read(70_000)
    if len(d) < 28:
        return False
    version, octets, quand = struct.unpack_from("<QQQ", d)
    if version == 1:
        nom = d[24:544]
    elif version == 2:
        nom = d[28 : 28 + 2 * struct.unpack_from("<I", d, 24)[0]]
    else:
        return False
    origine = nom.decode("utf-16-le", "replace").partition("\0")[0]
    date = _utc(filetime(quand))
    if not date or not re.match(r"[A-Za-z]:\\|\\\\", origine):
        return False
    sid = re.search(r"(S-1-5-21-[\d-]+)", sortie.element.nom)
    contenu = re.sub(r"\$I(?=[^/\\]*$)", "$R", sortie.element.nom)
    sortie.constat(
        "corbeille", date, "effacement",
        {
            "chemin_origine": propre(origine), "octets": octets, "sid": sid and sid[1],
            "contenu": sortie.element.situer(contenu)["fichier"],
        } | sortie.element.place(),
    )  # fmt: skip
    return True


def prefetch(chemin: Path, sortie: Sortie) -> None:
    import pyscca

    f = pyscca.file()
    try:
        f.open(str(chemin))
        nom, nombre = f.executable_filename, f.run_count
        dates = []
        for i in range(8 if f.format_version >= 26 else 1):
            with contextlib.suppress(OSError):
                dates.append(filetime(f.get_last_run_time_as_integer(i)))
        entier = next(
            (x for x in f.filenames if x.upper().endswith("\\" + (nom or "?").upper())), nom
        )
    except OSError as e:
        raise Illisible("fichier prefetch abîmé") from e
    # \VOLUME{…}\ ou \DEVICE\HARDDISKVOLUME2\ : seul le chemin compte.
    entier = re.sub(r"^\\(VOLUME\{[^}]*\}|DEVICE\\[^\\]+)", "", entier or "", flags=re.I) or nom
    for quand in dict.fromkeys(_utc(x) for x in dates if x):
        if quand:
            sortie.constat(
                "execution_programme", quand, "execution",
                {
                    "programme": propre(entier), "preuve": "Prefetch", "utilisateur": None,
                    "nombre": nombre, "sha1": None, "octets": None, "editeur": None,
                    "chemin": sortie.element.place()["fichier"],
                    "partition": sortie.element.place()["partition"],
                    "entree": sortie.element.place()["entree"],
                },
            )  # fmt: skip


def poubelle_xp(chemin: Path, sortie: Sortie) -> bool:
    """`INFO2`, le registre de la corbeille jusqu'à Windows XP : 800 octets par fichier jeté."""
    with chemin.open("rb") as f:
        tete = f.read(20)
        if len(tete) < 20 or struct.unpack_from("<I", tete, 12)[0] != 800:
            return False
        sid = re.search(r"(S-1-5-21-[\d-]+)", sortie.element.nom)
        trouve = False
        while len(fiche := f.read(800)) == 800:
            numero, lecteur, quand, octets = struct.unpack_from("<IIQI", fiche, 264)
            origine = fiche[284:].decode("utf-16-le", "replace").partition("\0")[0]
            date = _utc(filetime(quand))
            # Restauré ou vidé, un fichier perd ici la première lettre de son chemin court.
            if not date or not re.match(r"[A-Za-z]:\\|\\\\", origine):
                continue
            trouve = True
            suffixe = re.search(r"\.[^.\\]*$", origine)
            nom = f"D{chr(97 + lecteur % 26)}{numero}{suffixe[0] if suffixe else ''}"
            sortie.constat(
                "corbeille", date, "effacement",
                {
                    "chemin_origine": propre(origine), "octets": octets, "sid": sid and sid[1],
                    "contenu": sortie.element.place()["fichier"].rpartition("/")[0] + "/" + nom,
                    "sorti_de_la_corbeille": fiche[4] == 0 or None,
                } | sortie.element.place(),
            )  # fmt: skip
    return trouve


def pense_betes_10(chemin: Path) -> dict:
    """`plum.sqlite` de Windows 10 : une ligne par note."""
    import sqlite3

    mode = "ro" if Path(f"{chemin}-wal").exists() else "ro&immutable=1"
    try:
        with contextlib.closing(sqlite3.connect(f"file:{chemin}?mode={mode}", uri=True)) as c:
            c.text_factory = lambda x: x.decode("utf-8", "replace")
            lignes = c.execute("SELECT Text FROM Note LIMIT 5000").fetchall()
    except sqlite3.Error as e:
        raise Illisible("pense-bêtes abîmés") from e
    # Chaque paragraphe commence par son identifiant : « \id=… ».
    notes = [re.sub(r"\\id=[0-9a-f-]+ ?", "", str(x or "")) for (x,) in lignes]
    return {"titre": f"Pense-bêtes ({len(notes)})", "texte": "\n---\n".join(notes)}


def pense_betes(chemin: Path) -> dict:
    """`StickyNotes.snt` de Windows 7 : un dossier par note, son texte dans le flux 3."""
    import olefile

    notes = []
    with olefile.OleFileIO(chemin) as o:
        for flux in o.listdir()[:5000]:
            if len(flux) == 2 and flux[1] == "3":
                notes.append(o.openstream(flux).read(1024**2).decode("utf-16-le", "replace"))
    return {"titre": f"Pense-bêtes ({len(notes)})", "texte": "\n---\n".join(notes)}


# --- Index de recherche ---

INDEX_MAX = 300_000


def _deplier_xpress(d: bytes) -> bytes:
    """La longueur voulue, puis des données LZXPRESS avec codes de Huffman (MS-XCA, 2.2)."""
    voulu, d = struct.unpack_from("<H", d)[0], d[2:]
    tailles = [n for octet in d[:256] for n in (octet & 15, octet >> 4)]
    codes, code = {}, 0
    for taille in range(1, 16):
        for symbole in (s for s, n in enumerate(tailles) if n == taille):
            codes[taille, code] = symbole
            code += 1
        code <<= 1
    ou, sortie = 260, bytearray()
    tampon = struct.unpack_from("<H", d, 256)[0] << 16 | struct.unpack_from("<H", d, 258)[0]
    reserve = 16

    def prendre(n: int) -> int:
        nonlocal ou, tampon, reserve
        lu = tampon >> (32 - n) if n else 0
        tampon = tampon << n & 0xFFFFFFFF
        reserve -= n
        if reserve < 0:
            mot = int.from_bytes(d[ou : ou + 2], "little")
            ou += 2
            tampon |= mot << -reserve
            reserve += 16
        return lu

    while len(sortie) < voulu and ou <= len(d) + 4:
        taille = next((n for n in range(1, 16) if (n, tampon >> (32 - n)) in codes), 0)
        if not taille:
            break
        symbole = codes[taille, prendre(taille)]
        if symbole < 256:
            sortie.append(symbole)
            continue
        longueur, bits = symbole & 15, symbole - 256 >> 4
        if longueur == 15:
            longueur = d[ou] + 15
            ou += 1
            if longueur == 270:
                longueur = struct.unpack_from("<H", d, ou)[0]
                ou += 2
        recul = prendre(bits) + (1 << bits)
        if recul > len(sortie):
            break
        for _ in range(longueur + 3):
            sortie.append(sortie[-recul])
    return bytes(sortie[:voulu])


def _clair(d: bytes | None) -> str | None:
    """Windows 7 masque l'extrait par une suite connue, puis indique comment il est codé."""
    if not d:
        return None
    cle = 0x05000113 ^ len(d)
    lu = bytes(x ^ (cle >> (8 * (i & 3)) & 255) ^ (i & 255) for i, x in enumerate(d))
    genre, lu = lu[0], lu[1:]
    if genre & 2:
        lu = _deplier_xpress(lu)
    if genre & 1:
        return lu.decode("latin-1")
    # Des suites de lettres qui ont le même octet de poids fort.
    texte, ou = [], 0
    while ou + 2 <= len(lu):
        nombre, fort = lu[ou], lu[ou + 1]
        texte += (chr(fort << 8 | x) for x in lu[ou + 2 : ou + 2 + nombre])
        ou += 2 + nombre
    return "".join(texte)


def _date_index(d: bytes | None) -> datetime | None:
    """Grand-boutiste jusqu'à Windows 7, petit-boutiste ensuite."""
    for ordre in ("big", "little"):
        if d and len(d) == 8:
            quand = filetime(int.from_bytes(d, ordre))
            if quand and 1995 < quand.year < 2100:
                return quand
    return None


def index_de_recherche(chemin: Path, sortie: Sortie) -> None:
    """`Windows.edb` : ce que Windows a indexé, courriels et fichiers disparus compris."""
    import pyesedb

    base = pyesedb.file()
    try:
        base.open(str(chemin))
        table = next(
            (t for t in base.tables if t.name in ("SystemIndex_0A", "SystemIndex_PropertyStore")),
            None,
        )
    except OSError as e:
        raise Illisible("index de recherche abîmé") from e
    if table is None:
        raise Illisible("base ESE qui n'est pas un index de recherche")
    colonnes = {}
    for i in range(table.number_of_columns):
        nom = table.get_column(i).name
        colonnes[re.sub(r"^\d+[FT]?-", "", nom)] = i
    ancien = table.name == "SystemIndex_0A"
    abimes = 0
    for r in range(min(table.number_of_records, INDEX_MAX)):
        try:
            _ligne_index(table.get_record(r), colonnes, ancien, sortie)
        except (OSError, ValueError, struct.error, IndexError):
            abimes += 1
    if abimes:
        sortie.note(f"Index de recherche : {abimes} lignes abîmées.")


def _ligne_index(ligne: object, colonnes: dict, ancien: bool, sortie: Sortie) -> None:
    def t(nom: str) -> str | None:
        if nom not in colonnes:
            return None
        try:
            v = ligne.get_value_data_as_string(colonnes[nom])
        except OSError:
            v = None
        if not v:
            brut = ligne.get_value_data(colonnes[nom])
            v = brut.decode("utf-16-le", "replace") if brut and len(brut) % 2 == 0 else None
        return propre(v.rstrip("\0"), 20_000) if v else None

    def d(nom: str) -> datetime | None:
        return _date_index(ligne.get_value_data(colonnes[nom])) if nom in colonnes else None

    def octets(nom: str) -> bytes | None:
        return ligne.get_value_data(colonnes[nom]) if nom in colonnes else None

    chemin = t("System_ItemPathDisplay") or t("System_ItemUrl")
    resume = (
        _clair(octets("System_Search_AutoSummary")) if ancien else t("System_Search_AutoSummary")
    )
    resume = propre(resume, 20_000)
    if (
        t("System_Message_FromName")
        or t("System_Message_ToAddress")
        or d("System_Message_DateSent")
    ):
        de, adresse = t("System_Message_FromName"), t("System_Message_FromAddress")
        a, vers = t("System_Message_ToName"), t("System_Message_ToAddress")
        envoye, recu = d("System_Message_DateSent"), d("System_Message_DateReceived")
        smtp = (
            adresse
            if adresse and "@" in adresse and not adresse.lower().startswith("/o=")
            else None
        )
        from .texte import liens

        sortie.constat(
            "courriel", envoye or recu, "envoi" if envoye else "reception",
            {
                "boite": "index de recherche Windows", "dossier": chemin, "genre": "extrait indexé",
                "de": f"{de} <{smtp}>" if de and smtp and smtp != de else smtp or de,
                "a": f"{a} <{vers}>" if a and vers and a != vers else vers or a,
                "cc": t("System_Message_CcAddress"), "cci": t("System_Message_BccAddress"),
                "sujet": t("System_Subject"), "envoye_le": iso(envoye), "recu_le": iso(recu),
                "identifiant": None, "adresse_ip": None, "logiciel": None, "recupere": None,
                "pieces": t("System_Message_AttachmentNames"),
                "liens": "\n".join(liens(resume or "")) or None, "texte": resume,
                "texte_coupe": True,
            },
        )  # fmt: skip
        return
    if not chemin:
        return
    modifie = d("System_DateModified")
    sortie.constat(
        "fichier_indexe", modifie, "modification",
        {
            "chemin": chemin, "adresse": t("Microsoft_IE_TargetUrl") or t("System_Link_TargetUrl"),
            "genre": t("System_ItemTypeText") or t("System_ItemType"),
            "titre": t("System_Title"), "auteur": t("System_Author"),
            "cree_le": iso(d("System_DateCreated")), "modifie_le": iso(modifie),
            "vu_le": iso(d("System_Search_GatherTime")), "texte": resume,
        },
    )  # fmt: skip
