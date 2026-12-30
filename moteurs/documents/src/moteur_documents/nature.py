"""Ce qu'est un fichier d'après son contenu, et si son nom dit autre chose."""

import re
import tarfile
import zipfile
from pathlib import Path

TETE = 8192
# Le nom affiché de chaque nature.
NOMS = {
    "pst": "boîte Outlook", "msg": "courriel Outlook", "eml": "courriel", "mbox": "boîte MBOX",
    "docx": "document Word", "xlsx": "classeur Excel", "pptx": "présentation PowerPoint",
    "odt": "texte OpenDocument", "ods": "classeur OpenDocument",
    "odp": "présentation OpenDocument", "doc": "document Word 97-2003",
    "xls": "classeur Excel 97-2003", "ppt": "présentation PowerPoint 97-2003",
    "ole": "fichier composé de Microsoft", "chiffre": "document Office chiffré",
    "one": "bloc-notes OneNote", "accdb": "base Access", "vsdx": "dessin Visio",
    "pdf": "PDF", "rtf": "texte RTF", "xps": "document XPS", "epub": "livre EPUB",
    "jpeg": "image JPEG", "png": "image PNG", "gif": "image GIF", "tiff": "image TIFF",
    "bmp": "image BMP", "webp": "image WebP", "heic": "image HEIC", "svg": "image SVG",
    "psd": "image Photoshop", "ico": "icône", "wmf": "image WMF ou EMF",
    "zip": "archive ZIP", "tar": "archive TAR", "gz": "fichier compressé GZIP",
    "bz2": "fichier compressé BZIP2", "xz": "fichier compressé XZ", "7z": "archive 7-Zip",
    "rar": "archive RAR", "cab": "archive CAB", "iso": "image de CD ou de DVD",
    "apk": "application Android", "jar": "programme Java", "exe": "programme Windows",
    "elf": "programme Linux", "macho": "programme macOS", "lnk": "raccourci Windows",
    "sqlite": "base SQLite", "regf": "ruche du registre", "evtx": "journal Windows",
    "plist": "liste de propriétés Apple", "mp3": "son MP3", "wav": "son WAV", "ogg": "média OGG",
    "flac": "son FLAC", "mp4": "vidéo MP4 ou QuickTime", "avi": "vidéo AVI", "mkv": "vidéo MKV",
    "asf": "média Windows Media", "amr": "son AMR", "flv": "vidéo Flash", "mpeg": "vidéo MPEG",
    "html": "page web", "xml": "fichier XML", "texte": "texte", "vide": "fichier vide",
    "vcf": "carnet de contacts", "ics": "agenda", "ab": "sauvegarde Android",
    "activite": "activité d'un compte Google", "sms_backup": "sauvegarde de SMS",
    "snt": "pense-bêtes de Windows",
    "plum": "pense-bêtes de Windows",
    "prefetch": "trace d'exécution (prefetch)", "edb": "base ESE",
    "corbeille": "fiche de corbeille",
    "liste_auto": "liste de raccourcis", "liste_fixe": "liste de raccourcis",
    "inconnu": "contenu non reconnu",
}  # fmt: skip
DEBUTS = (
    (b"!BDN", "pst"), (b"%PDF-", "pdf"), (b"{\\rtf", "rtf"), (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"), (b"GIF87a", "gif"), (b"GIF89a", "gif"),
    (b"II*\0", "tiff"), (b"MM\0*", "tiff"), (b"8BPS", "psd"), (b"\x1f\x8b", "gz"), (b"BZh", "bz2"),
    (b"\xfd7zXZ\0", "xz"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
    (b"MSCF", "cab"), (b"ANDROID BACKUP\n", "ab"), (b"\x7fELF", "elf"),
    (b"SQLite format 3\0", "sqlite"), (b"regf", "regf"),
    (b"ElfFile\0", "evtx"), (b"bplist00", "plist"), (b"ID3", "mp3"), (b"OggS", "ogg"),
    (b"fLaC", "flac"), (b"\x1a\x45\xdf\xa3", "mkv"), (b"#!AMR", "amr"), (b"FLV\x01", "flv"),
    (b"\0\0\x01\xba", "mpeg"), (b"\0\0\x01\xb3", "mpeg"),
    (b"\x30\x26\xb2\x75\x8e\x66\xcf\x11", "asf"),
    (b"L\0\0\0\x01\x14\x02\0", "lnk"), (b"\0\x01\0\0Standard ACE DB", "accdb"),
    (b"\0\x01\0\0Standard Jet DB", "accdb"), (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "one"),
    (b"\xd7\xcd\xc6\x9a", "wmf"), (b"\x01\0\0\0\x6c\0\0\0", "wmf"),
    (b"\xcf\xfa\xed\xfe", "macho"), (b"\xce\xfa\xed\xfe", "macho"),
)  # fmt: skip
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ENTETE = re.compile(
    rb"^(?:from|to|subject|date|received|message-id|mime-version|return-path|delivered-to|cc|"
    rb"content-type|x-[\w-]+|reply-to|sender|dkim-signature|authentication-results):",
    re.I | re.M,
)
# Ce qu'une extension annonce. Une extension absente d'ici ne peut pas être trompeuse.
IMAGES = {"jpeg", "png", "gif", "tiff", "bmp", "webp", "heic", "psd", "svg", "ico"}
MEDIAS = {"mp3", "wav", "ogg", "flac", "mp4", "avi", "mkv", "asf", "amr", "flv", "mpeg"}
ANNONCES = {
    "pst": {"pst"}, "ost": {"pst"}, "msg": {"msg", "ole"}, "eml": {"eml", "mbox"},
    **dict.fromkeys(("docx", "docm", "dotx", "dotm"), {"docx", "chiffre"}),
    **dict.fromkeys(("xlsx", "xlsm", "xltx", "xlsb"), {"xlsx", "chiffre"}),
    **dict.fromkeys(("pptx", "pptm", "ppsx", "potx"), {"pptx", "chiffre"}),
    "doc": {"doc", "docx", "rtf", "chiffre", "html", "xml", "ole"},
    "xls": {"xls", "xlsx", "chiffre", "html", "xml", "ole"},
    **dict.fromkeys(("ppt", "pps"), {"ppt", "pptx", "chiffre", "ole"}),
    "odt": {"odt"}, "ods": {"ods"}, "odp": {"odp"}, "pdf": {"pdf"}, "rtf": {"rtf"},
    "xps": {"xps"}, "oxps": {"xps"}, "one": {"one"}, "epub": {"epub"},
    **dict.fromkeys(("jpg", "jpeg", "png", "gif", "tif", "tiff", "bmp", "webp", "heic"), IMAGES),
    "svg": {"svg", "xml", "html"},
    **dict.fromkeys(
        ("mp3", "wav", "ogg", "flac", "mp4", "m4a", "mov", "avi", "mkv", "wmv", "wma", "amr",
         "flv", "mpg", "mpeg", "3gp"), MEDIAS,
    ),
    "zip": {"zip"}, "7z": {"7z"}, "rar": {"rar"}, "gz": {"gz"}, "tar": {"tar"}, "cab": {"cab"},
    **dict.fromkeys(("txt", "csv", "log", "ini"), {"html", "xml", "eml", "mbox"}),
    **dict.fromkeys(("db", "sqlite", "sqlite3"), {"sqlite", "ole"}),
}  # fmt: skip
# Des natures trop larges pour accuser un nom.
VAGUES = {"texte", "vide", "inconnu"}


def _zip(chemin: Path) -> str:
    try:
        with zipfile.ZipFile(chemin) as z:
            noms = {x.filename for x in z.infolist()[:20_000]}
            genre = z.read("mimetype")[:100] if "mimetype" in noms else b""
    except (OSError, ValueError, RuntimeError, KeyError, zipfile.BadZipFile):
        return "zip"
    if "[Content_Types].xml" in noms:
        for dossier, nature in (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx"),
                                ("visio/", "vsdx")):  # fmt: skip
            if any(n.startswith(dossier) for n in noms):
                return nature
        if any(n.lower().endswith((".fdseq", ".fpage")) for n in noms):
            return "xps"
    for fin, nature in ((b"opendocument.text", "odt"), (b"opendocument.spreadsheet", "ods"),
                        (b"opendocument.presentation", "odp"), (b"epub+zip", "epub")):  # fmt: skip
        if genre.strip().endswith(fin):
            return nature
    if "AndroidManifest.xml" in noms:
        return "apk"
    return "jar" if "META-INF/MANIFEST.MF" in noms else "zip"


def _ole(chemin: Path) -> str:
    import olefile

    try:
        with olefile.OleFileIO(chemin) as o:
            for flux, nature in (("EncryptedPackage", "chiffre"), ("WordDocument", "doc"),
                                 ("Workbook", "xls"), ("Book", "xls"),
                                 ("PowerPoint Document", "ppt"),
                                 ("__properties_version1.0", "msg")):  # fmt: skip
                if o.exists(flux):
                    return nature
    except Exception:  # noqa: S110
        # olefile lève des erreurs très variées sur un fichier abîmé.
        pass
    return "ole"


def _texte(tete: bytes, entier: bool) -> str | None:
    if tete.startswith((b"\xff\xfe", b"\xfe\xff")):
        return tete.decode("utf-16", errors="ignore")
    if b"\0" in tete:
        return None
    # Un caractère UTF-8 peut être coupé par la fin de la tête.
    for coupe in range(1 if entier else 4):
        try:
            return tete[: len(tete) - coupe].decode("utf-8")
        except UnicodeDecodeError:
            continue
    controles = sum(c < 32 and c not in b"\t\n\r\f\x1b" for c in tete)
    return tete.decode("cp1252", errors="replace") if controles == 0 else None


def reconnaitre(chemin: Path, nom: str) -> str:
    with chemin.open("rb") as f:
        tete = f.read(TETE)
        entier = len(tete) < TETE
        f.seek(0x8001)
        iso = f.read(5)
    if not tete:
        return "vide"
    if tete.startswith(b"PK\x03\x04") or tete.startswith(b"PK\x05\x06"):
        return _zip(chemin)
    if tete.startswith(OLE):
        fin = nom.lower()
        if fin.endswith(".automaticdestinations-ms"):
            return "liste_auto"
        return "snt" if fin.endswith(".snt") else _ole(chemin)
    if nom.lower().endswith(".customdestinations-ms"):
        return "liste_fixe"
    # Windows 10 compresse ces fichiers.
    if tete[4:8] == b"SCCA" or (tete[:3] == b"MAM" and nom.lower().endswith(".pf")):
        return "prefetch"
    if nom.endswith(("_sms_backup", "_mms_backup")) and tete[:1] == b"\x78":
        return "sms_backup"
    if tete[4:8] == b"\xef\xcd\xab\x89":
        return "edb"
    if nom.lower().endswith("plum.sqlite") and tete.startswith(b"SQLite format 3\0"):
        return "plum"
    for debut, nature in DEBUTS:
        if tete.startswith(debut):
            return nature
    if tete[:4] == b"RIFF":
        return {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp"}.get(tete[8:12], "inconnu")
    if tete[4:8] == b"ftyp":
        heic = (b"heic", b"heix", b"mif1", b"hevc")
        return "heic" if tete[8:12] in heic else "mp4"
    if tete[:2] == b"MZ" and len(tete) > 0x40:
        return "exe"
    if tete[:2] == b"BM" and len(tete) > 30 and tete[6:10] == b"\0\0\0\0":
        return "bmp"
    if tete[0] == 0xFF and len(tete) > 2 and tete[1] & 0xE6 == 0xE2:
        return "mp3"
    if iso == b"CD001":
        return "iso"
    if tete[257:262] == b"ustar" and tarfile.is_tarfile(chemin):
        return "tar"
    texte = _texte(tete, entier)
    if texte is None:
        return "inconnu"
    return _texte_precis(tete.lstrip(b"\xef\xbb\xbf"), texte)


def _texte_precis(tete: bytes, texte: str) -> str:
    if re.match(rb"BEGIN:VCALENDAR\s", tete, re.I):
        return "ics"
    entetes = {x.group().lower() for x in ENTETE.finditer(tete.partition(b"\n\n")[0])}
    if re.match(rb"From \S+", tete) and entetes:
        return "mbox"
    corps = re.sub(rb"^\d+\s*\r?\n", b"", tete)
    premiere = corps.split(b"\n", 1)[0]
    if len(entetes) >= 2 and re.match(rb"[A-Za-z][\w-]*:", premiere):
        return "eml"
    debut = texte.lstrip("\ufeff \t\r\n")[:500].lower()
    if debut.startswith(("<!doctype html", "<html")):
        return "html"
    if "<svg" in debut:
        return "svg"
    return "xml" if debut.startswith("<?xml") else "texte"


def extension(nom: str) -> str:
    base = re.split(r"[\\/]", nom)[-1]
    return base.rpartition(".")[2].lower() if "." in base else ""


def trompeuse(nom: str, nature: str) -> bool:
    """Le nom annonce un genre de fichier, le contenu en est clairement un autre."""
    attendues = ANNONCES.get(extension(nom))
    return bool(attendues) and nature not in VAGUES and nature not in attendues
