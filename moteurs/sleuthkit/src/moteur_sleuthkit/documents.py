"""Sort de l'image ce que lit le moteur des courriels et documents, dans une seule archive.

Messageries, documents et images des utilisateurs, traces d'ouverture de Windows, bases des
téléphones : effacés compris, et anciennes versions des clichés de Windows. Le nom d'un membre est
« volume-PARTITION/entree-ENTREE/chemin d'origine » ; son commentaire garde ses dates en JSON.
Aucun chemin de l'image ne sert à écrire."""

import hashlib
import json
import re
import shutil
import zipfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .journaux import BLOC, CONTENU, RESERVE, Copier
from .traces import CHROMIUM, FIREFOX

ARCHIVE = "documents.zip"
FICHIERS_MAX = 20_000
OCTETS_MAX = 12 * 1024**3
# Une vidéo ou une image de disque posée chez l'utilisateur ne doit pas prendre toute la place.
FICHIER_MAX = 512 * 1024**2
BOITE_MAX = 20 * 1024**3
I = re.IGNORECASE  # noqa: E741

BOITES = re.compile(
    r".*\.(?:pst|ost|mbox|mbx|msg|eml|emlx|partial\.emlx)"
    r"|/.*/(?:Mail|ImapMail)/(?:.*/)?[^/.]+"
    r"|/var/(?:spool/)?mail/[^/]+"
    r"|/.*/(?:cur|new)/[^/]+:2,[A-Z]*",
    I,
)
TRACES = re.compile(
    r"/.*/Recent/(?:.*/)?[^/]+\.(?:lnk|automaticDestinations-ms|customDestinations-ms)"
    r"|/(?:Users|Documents and Settings)/[^/]+/(?:Desktop|Bureau)/[^/]+\.lnk"
    r"|/\$Recycle\.Bin/[^/]+/\$I[^/]+|/RECYCLER/[^/]+/INFO2"
    r"|/Windows/Prefetch/[^/]+\.pf"
    r"|/.*/(?:StickyNotes\.snt|plum\.sqlite|Windows\.edb)"
    r"|/.*/Google/Drive/(?:.*/)?(?:sync_log\.log|snapshot\.db)",
    I,
)
# Messages, appels, contacts et visites, là où les rangent Android, iOS, macOS, Linux et Skype.
BASES = re.compile(
    r"/.*/(?:mmssms\.db|bugle_db|contacts2\.db|calllog\.db|msgstore\.db|wa\.db|threads_db2"
    r"|sms\.db|chat\.db|ChatStorage\.sqlite|CallHistory\.storedata|call_history\.db"
    r"|AddressBook\.sqlitedb|AddressBook-v22\.abcddb|main\.db|places\.sqlite|History\.db"
    r"|(?:Chrome|Chromium|BraveSoftware|app_chrome|com\.android\.chrome|google-chrome|chromium)"
    r"/.*/History)",
    I,
)
SUITE = "-wal"
# Dossiers du système : ni documents, ni images de l'utilisateur.
SYSTEME = re.compile(
    r"/(?:Windows(?:\.old)?|Program Files(?: \(x86\))?|ProgramData|System Volume Information"
    r"|Recovery|PerfLogs|MSOCache|Boot|EFI|\$Extend|\$WINDOWS\.~BT|Config\.Msi"
    r"|bin|boot|dev|etc|lib(?:32|64)?|opt|proc|run|sbin|snap|sys|usr|var"
    r"|app|dalvik-cache|misc|Applications|Library|System|private|cores|data/(?!media/)|vendor|product|apex)/",
    I,
)
JAMAIS = re.compile(
    r"/(?:Boot|EFI|System Volume Information|\$WINDOWS\.~BT)/|/(?:bootmgr|BOOTNXT|BOOTSECT\.BAK"
    r"|pagefile\.sys|hiberfil\.sys|swapfile\.sys)|.*/ntuser\.dat[^/]*|.*/desktop\.ini"
    r"|.*/Thumbs\.db",
    I,
)
PROFILS = re.compile(
    r"/(?:Users|Documents and Settings|home)/[^/]+/(?:AppData|Application Data|Local Settings"
    r"|Library|snap|\.[^/]+)/|/root/\.[^/]+/|.*/(?:node_modules|\.git|__pycache__)/",
    I,
)
# Les pièces jointes ouvertes depuis Outlook.
OUTLOOK = re.compile(r"/.*/Content\.Outlook/.*", I)
WINDOWS = re.compile(
    r"/(?:Windows/System32|usr/bin|System/Library|data/data|data/com\.android\.[^/]+)/", I
)
LISIBLE = re.compile(
    r".*\.(?:docx?|docm|dotx?|xlsx?|xlsm|xlsb|pptx?|pptm|ppsx?|odt|ods|odp|pdf|rtf|txt|csv|md|html?"
    r"|xps|oxps|vcf|zip|7z|rar|tar|gz|tgz|jpe?g|png|gif|tiff?|bmp|webp|heic|one|xml|json|log"
    r"|db|sqlite3?|lnk)",
    I,
)


@dataclass
class Extraction:
    constats: list[dict] = field(default_factory=list)
    octets: int = 0
    illisibles: int = 0
    # Laissés de côté : trop nombreux ou trop gros.
    restants: int = 0
    # Le serveur n'a plus de place : une autre analyse, plus tard, les lira.
    sans_place: int = 0


def interet(chemin: str, avec_systeme: bool) -> int | None:
    """Rang de lecture d'un fichier, le plus petit d'abord. None : il n'est pas à sortir."""
    base = chemin.removesuffix(SUITE)
    if TRACES.fullmatch(base):
        return 0
    if BOITES.fullmatch(base):
        return 1
    if BASES.fullmatch(base):
        return 2
    if OUTLOOK.fullmatch(chemin):
        return 3
    if chemin.startswith("/$") and not chemin.lower().startswith(("/$recycle.bin/", "/$orphan")):
        return None
    if JAMAIS.match(chemin) or avec_systeme and (SYSTEME.match(chemin) or PROFILS.match(chemin)):
        return None
    # Sur une clé ou un CD, un document peut porter un nom de film : tout est à regarder.
    return 4 if LISIBLE.fullmatch(chemin) else 5


def _choisir(fichiers: Callable[[], Iterable[dict]]) -> list[tuple[int, dict]]:
    avec_systeme = {
        c["donnees"]["partition"] for c in fichiers() if WINDOWS.match(c["donnees"]["chemin"])
    }
    choisis, vus = [], set()
    for constat in fichiers():
        d = constat["donnees"]
        if (
            d["nature"] != "fichier" or d["entree_reutilisee"] or not d["octets"]
            or not CONTENU.fullmatch(d["entree"]) or d["chemin"].endswith("(Volume Label Entry)")
        ):  # fmt: skip
            continue
        cle = d["partition"], d["entree"]
        rang = interet(d["chemin"], d["partition"] in avec_systeme)
        if rang is not None and cle not in vus:
            vus.add(cle)
            choisis.append((rang, constat))
    # À rang égal : les fichiers présents, puis les plus petits. Le budget en couvre ainsi le plus.
    choisis.sort(
        key=lambda c: (
            c[0], bool(c[1]["donnees"].get("cliche_du")), c[1]["donnees"]["efface"],
            c[1]["donnees"]["octets"],
        )
    )  # fmt: skip
    return choisis


def _membre(d: dict) -> zipfile.ZipInfo:
    chemin = re.sub(r"[\x00-\x1f\\:*?\"<>|]", "_", d["chemin"].lstrip("/"))
    # Un dossier « .. » ferait écrire ailleurs celui qui ouvrirait l'archive à la main.
    chemin = "/".join("_" if x in ("", ".", "..") else x for x in chemin.split("/"))
    # Sans date : elle changerait l'empreinte de l'archive à chaque analyse.
    membre = zipfile.ZipInfo(f"volume-{d['partition']}/entree-{d['entree']}/{chemin[-2000:]}")
    membre.compress_type = zipfile.ZIP_DEFLATED
    membre.comment = json.dumps(
        {
            "cree_le": d["cree_le"],
            "modifie_le": d["modifie_le"],
            "efface": d["efface"],
            "cliche_du": d.get("cliche_du"),
            # Les historiques des navigateurs que `traces` lit déjà.
            "lu": not d["efface"]
            and not d.get("cliche_du")
            and bool(CHROMIUM.fullmatch(d["chemin"]) or FIREFOX.fullmatch(d["chemin"])),
        }  # fmt: skip
    ).encode()
    return membre


def _blocs(source: Path) -> Iterator[bytes]:
    with source.open("rb") as f:
        while bloc := f.read(BLOC):
            yield bloc


def extraire(
    fichiers: Callable[[], Iterable[dict]], copier: Copier, bruts: Path, travail: Path
) -> Extraction:
    """La même image rend toujours la même archive."""
    e = Extraction()
    travail.mkdir(exist_ok=True)
    provisoire, archive = travail / "document", travail / ARCHIVE
    with zipfile.ZipFile(archive, "w", compresslevel=1) as z:
        for rang, constat in _choisir(fichiers):
            d = constat["donnees"]
            if (
                len(e.constats) >= FICHIERS_MAX
                or d["octets"] > (BOITE_MAX if rang == 1 else FICHIER_MAX)
                or e.octets + d["octets"] > OCTETS_MAX
                and rang > 1
            ):
                e.restants += 1
                continue
            if shutil.disk_usage(travail).free - RESERVE < 2 * d["octets"]:
                e.sans_place += 1
                continue
            entier = copier(d["entree"], d["partition"], provisoire)
            # Un fichier effacé peut n'être lisible qu'en partie : le début sert encore.
            if not provisoire.stat().st_size or not entier and not d["efface"]:
                e.illisibles += 1
                continue
            empreinte, vide, membre = hashlib.sha256(), True, _membre(d)
            for bloc in _blocs(provisoire):
                empreinte.update(bloc)
                vide = vide and bloc.count(0) == len(bloc)
            if vide:
                # Un fichier effacé dont la place a été remise à zéro.
                e.illisibles += 1
                continue
            membre.file_size = provisoire.stat().st_size
            with z.open(membre, "w", force_zip64=True) as cible:
                for bloc in _blocs(provisoire):
                    cible.write(bloc)
            e.octets += membre.file_size
            e.constats.append({
                "type": "document_extrait", "date": constat["date"],
                "type_date": constat["type_date"], "sources": constat["sources"],
                "donnees": {
                    "chemin": d["chemin"], "nom": membre.filename, "octets": membre.file_size,
                    "sha256": empreinte.hexdigest(), "partition": d["partition"],
                    "entree": d["entree"], "efface": d["efface"], "cliche_du": d.get("cliche_du"),
                },
            })  # fmt: skip
    provisoire.unlink(missing_ok=True)
    if e.constats:
        archive.rename(bruts / ARCHIVE)
    return e
