"""Lit dans l'image les tâches planifiées de Windows et l'historique des navigateurs.

Chaque fichier est copié, lu sur sa copie, puis rangé dans une archive des sorties brutes.
Son contenu vient de la preuve : il peut être abîmé ou piégé."""

import hashlib
import re
import shutil
import sqlite3
import time
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import unquote
from xml.etree import ElementTree as ET

import pyesedb

from .journaux import BLOC, CONTENU, RESERVE, Copier

ARCHIVE = "traces-windows.zip"
TACHE = re.compile(r"/Windows/System32/Tasks/(.+)", re.IGNORECASE)
PROFIL = r"/Users/([^/]+)/AppData/(?:Local|Roaming)/"
CHROMIUM = re.compile(
    PROFIL + r"(?:.+/)?(Chrome|Chromium|Edge|Brave-Browser|Vivaldi|Opera [^/]+)"
    r"/(?:User Data/)?(?:([^/]+)/)?History",
    re.IGNORECASE,
)
FIREFOX = re.compile(PROFIL + r"Mozilla/Firefox/Profiles/([^/]+)/places\.sqlite", re.IGNORECASE)
WINDOWS = re.compile(PROFIL + r"Microsoft/Windows/WebCache/WebCacheV01\.dat", re.IGNORECASE)
# Une base SQLite range à côté d'elle ce qu'elle n'a pas encore écrit.
SUITES = ("-wal", "-journal")
FICHIERS_MAX = 5_000
TACHE_OCTETS_MAX = 4 * 1024**2
LIGNES_MAX = 200_000
SECONDES_MAX = 120
TEXTE_MAX = 4_000
EPOQUE_WINDOWS = datetime(1601, 1, 1, tzinfo=UTC)
EPOQUE_UNIX = datetime(1970, 1, 1, tzinfo=UTC)
TYPES_DATE = {
    "tache_planifiee": "creation", "visite_web": "visite", "telechargement_web": "telechargement",
}  # fmt: skip
DECLENCHEURS = {
    "TimeTrigger": "à une date", "CalendarTrigger": "selon un calendrier",
    "BootTrigger": "au démarrage", "LogonTrigger": "à l'ouverture de session",
    "RegistrationTrigger": "dès son enregistrement", "IdleTrigger": "au repos",
    "EventTrigger": "sur un événement", "SessionStateChangeTrigger": "sur un changement de session",
}  # fmt: skip


@dataclass
class Traces:
    constats: list[dict] = field(default_factory=list)
    taches: int = 0
    historiques: int = 0
    illisibles: list[str] = field(default_factory=list)


class Illisible(Exception):
    pass


def ecrivable(texte: str) -> str:
    """Une moitié de caractère, qu'un nom piégé peut contenir, ne s'écrit pas en UTF-8."""
    return texte.encode("utf-8", errors="replace").decode()


def _couper(valeur: object) -> str | None:
    texte = ecrivable(str(valeur)).replace("\0", "").strip() if valeur is not None else ""
    return texte[:TEXTE_MAX] or None


def _date(epoque: datetime, microsecondes: object) -> str | None:
    if not isinstance(microsecondes, int) or microsecondes <= 0:
        return None
    try:
        return (epoque + timedelta(microseconds=microsecondes)).isoformat()
    except OverflowError:
        return None


# --- Tâches planifiées


def lire_tache(contenu: bytes) -> dict:
    """Ce que fait une tâche, quand et sous quel compte."""
    # Un tel fichier n'a jamais de DTD : la refuser écarte les entités piégées.
    codage = "utf-16" if contenu[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
    texte = contenu.decode(codage, errors="replace")
    if "<!DOCTYPE" in texte:
        raise Illisible
    try:
        # Le texte est déjà décodé : l'en-tête annoncerait un autre codage.
        racine = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", texte))  # noqa: S314
    except ET.ParseError as e:
        raise Illisible from e
    for e in racine.iter():
        e.tag = e.tag.rpartition("}")[2]
    if racine.tag != "Task":
        raise Illisible

    def valeur(chemin: str) -> str | None:
        return _couper(racine.findtext(chemin))

    actions, arguments, dossiers = [], [], []
    for action in racine.iterfind("Actions/*"):
        if action.tag == "Exec":
            actions.append(action.findtext("Command") or "")
            arguments.append(action.findtext("Arguments") or "")
            dossiers.append(action.findtext("WorkingDirectory") or "")
        elif action.tag == "ComHandler":
            actions.append(f"Composant {action.findtext('ClassId') or ''}")
            arguments.append(action.findtext("Data") or "")
        else:
            actions.append(action.tag)
    declencheurs = []
    for d in racine.iterfind("Triggers/*"):
        phrase = DECLENCHEURS.get(d.tag, d.tag)
        if debut := d.findtext("StartBoundary"):
            phrase += f", à partir de {debut}"
        if intervalle := d.findtext("Repetition/Interval"):
            phrase += f", toutes les {intervalle}"
        if (d.findtext("Enabled") or "").strip().lower() == "false":
            phrase += " (désactivé)"
        declencheurs.append(phrase)
    return {
        "commande": _couper("\n".join(actions)),
        "arguments": _couper("\n".join(filter(None, arguments))),
        "dossier_de_travail": _couper("\n".join(filter(None, dossiers))),
        "declencheurs": _couper("\n".join(declencheurs)),
        "compte": valeur("Principals/Principal/UserId") or valeur("Principals/Principal/GroupId"),
        "privileges_eleves": valeur("Principals/Principal/RunLevel") == "HighestAvailable",
        "active": (valeur("Settings/Enabled") or "true").lower() != "false",
        "cachee": (valeur("Settings/Hidden") or "false").lower() == "true",
        "auteur": valeur("RegistrationInfo/Author"),
        # Heure de l'ordinateur, sans fuseau : elle reste un texte.
        "date_declaree": valeur("RegistrationInfo/Date"),
    }


# --- Historique des navigateurs


def _ouvrir(base: Path) -> sqlite3.Connection:
    connexion = sqlite3.connect(base)
    # Une base piégée ne doit ni lancer de fonction ni tourner sans fin.
    connexion.execute("PRAGMA trusted_schema = OFF")
    fin = time.monotonic() + SECONDES_MAX
    connexion.set_progress_handler(lambda: time.monotonic() > fin, 100_000)
    connexion.text_factory = lambda octets: octets.decode("utf-8", errors="replace")
    return connexion


def _lignes(connexion: sqlite3.Connection, requete: str) -> Iterator[tuple]:
    yield from connexion.execute(f"{requete} LIMIT {LIGNES_MAX}")


def lire_chromium(base: Path) -> Iterator[tuple[str, str | None, dict]]:
    c = _ouvrir(base)
    try:
        for quand, adresse, titre, nombre in _lignes(
            c,
            "SELECT v.visit_time, u.url, u.title, u.visit_count FROM visits v"
            " JOIN urls u ON u.id = v.url ORDER BY v.visit_time, v.id",
        ):
            yield (
                "visite_web", _date(EPOQUE_WINDOWS, quand),
                {"adresse": _couper(adresse), "titre": _couper(titre), "visites": nombre},
            )  # fmt: skip
        # Les versions de Chrome d'avant 2016 ne notent pas la page d'où vient un téléchargement.
        colonnes = {nom for _, nom, *_ in c.execute("PRAGMA table_info(downloads)")}
        origine = next((f"d.{n}" for n in ("tab_url", "referrer") if n in colonnes), "NULL")
        for quand, adresse, cible, recus, total, page in _lignes(
            c,
            # « origine » est un nom de colonne choisi ci-dessus, pas un texte de la preuve.
            "SELECT d.start_time, (SELECT url FROM downloads_url_chains WHERE id = d.id"  # noqa: S608
            " ORDER BY chain_index DESC LIMIT 1), d.target_path, d.received_bytes, d.total_bytes,"
            f" {origine} FROM downloads d ORDER BY d.start_time, d.id",
        ):
            yield (
                "telechargement_web", _date(EPOQUE_WINDOWS, quand),
                {
                    "adresse": _couper(adresse), "cible": _couper(cible), "octets": recus,
                    "complet": recus == total, "page": _couper(page),
                },
            )  # fmt: skip
    finally:
        c.close()


def lire_firefox(base: Path) -> Iterator[tuple[str, str | None, dict]]:
    c = _ouvrir(base)
    try:
        for quand, adresse, titre, nombre in _lignes(
            c,
            "SELECT v.visit_date, p.url, p.title, p.visit_count FROM moz_historyvisits v"
            " JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date, v.id",
        ):
            yield (
                "visite_web", _date(EPOQUE_UNIX, quand),
                {"adresse": _couper(adresse), "titre": _couper(titre), "visites": nombre},
            )  # fmt: skip
        for quand, adresse, cible in _lignes(
            c,
            "SELECT a.dateAdded, p.url, a.content FROM moz_annos a"
            " JOIN moz_places p ON p.id = a.place_id"
            " JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id"
            " WHERE n.name = 'downloads/destinationFileURI' ORDER BY a.dateAdded, a.id",
        ):
            yield (
                "telechargement_web", _date(EPOQUE_UNIX, quand),
                {
                    "adresse": _couper(adresse), "cible": _couper(unquote(str(cible))),
                    "octets": None, "complet": None, "page": None,
                },
            )  # fmt: skip
    finally:
        c.close()


def _texte(ligne: pyesedb.record, colonne: int) -> str | None:
    # Une valeur longue est rangée à part : la ligne n'en garde que le numéro.
    if ligne.is_long_value(colonne):
        longue = ligne.get_value_data_as_long_value(colonne)
        return longue.get_data_as_string() if longue else None
    return ligne.get_value_data_as_string(colonne)


def _table(base: pyesedb.file, nom: str) -> Iterator[dict]:
    table = base.get_table_by_name(nom)
    if table is None:
        return
    colonnes = {
        table.get_column(i).name: i
        for i in range(table.number_of_columns)
        if table.get_column(i).name in ("ContainerId", "Name", "Url", "AccessedTime", "AccessCount")
    }
    for numero in range(min(table.number_of_records, LIGNES_MAX)):
        ligne = table.get_record(numero)
        yield {
            colonne: _texte(ligne, i)
            if colonne in ("Name", "Url")
            else ligne.get_value_data_as_integer(i)
            for colonne, i in colonnes.items()
        }


def lire_windows(base: Path) -> Iterator[tuple[str, str | None, dict]]:
    """L'historique commun d'Internet Explorer et de l'Explorateur, fichiers ouverts compris."""
    ese = pyesedb.file()
    ese.open(str(base))
    try:
        vus = set()
        for conteneur in list(_table(ese, "Containers")):
            if not re.match(r"History|MSHist", (conteneur.get("Name") or "").strip("\0"), re.I):
                continue
            for ligne in _table(ese, f"Container_{conteneur['ContainerId']}"):
                # « Visited: compte@adresse », ou « :date: compte@adresse » pour un jour donné.
                adresse = re.sub(r"^(Visited|:?\d+): *[^@/]*@", "", ligne.get("Url") or "")
                adresse = _couper(adresse)
                quand = _date(EPOQUE_WINDOWS, (ligne.get("AccessedTime") or 0) // 10)
                if not adresse or adresse.startswith(":Host:") or (adresse, quand) in vus:
                    continue
                vus.add((adresse, quand))
                yield (
                    "visite_web", quand,
                    {"adresse": adresse, "titre": None, "visites": ligne.get("AccessCount")},
                )  # fmt: skip
    finally:
        ese.close()


# --- Choix et copie des fichiers


def _choisir(d: dict) -> tuple | None:
    """Le lecteur d'un fichier du disque et ce que son chemin apprend, ou rien."""
    chemin = d["chemin"]
    if m := TACHE.fullmatch(chemin):
        return None if d["octets"] > TACHE_OCTETS_MAX else (lire_tache, {"nom": m[1]})
    if m := CHROMIUM.fullmatch(chemin):
        return lire_chromium, {"utilisateur": m[1], "navigateur": m[2], "profil": m[3]}
    if m := FIREFOX.fullmatch(chemin):
        return lire_firefox, {"utilisateur": m[1], "navigateur": "Firefox", "profil": m[2]}
    if m := WINDOWS.fullmatch(chemin):
        navigateur = "Internet Explorer ou Explorateur"
        return lire_windows, {"utilisateur": m[1], "navigateur": navigateur, "profil": None}
    return None


def _presents(fichiers: Iterable[dict]) -> Iterator[dict]:
    for c in fichiers:
        d = c["donnees"]
        if (
            c["type"] == "fichier_disque" and d["nature"] == "fichier" and not d["efface"]
            and d["octets"] and CONTENU.fullmatch(d["entree"])
        ):  # fmt: skip
            yield c


def _retenir(fichiers: Iterable[dict]) -> tuple[list[tuple], dict]:
    """Les fichiers à lire, et les suites des bases SQLite par volume et chemin."""
    choisis, suites = [], {}
    for constat in _presents(fichiers):
        d = constat["donnees"]
        if d["chemin"].endswith(SUITES) and _choisir(
            d | {"chemin": re.sub(r"-(wal|journal)$", "", d["chemin"])}
        ):
            suites[d["partition"], d["chemin"]] = d
        elif choix := _choisir(d):
            choisis.append((constat, *choix))
    return choisis, suites


def _ranger(z: zipfile.ZipFile, source: Path, d: dict) -> str:
    """Copie un fichier dans l'archive, sous un nom qui ne vient pas de la preuve."""
    empreinte = hashlib.sha256()
    # Sans date : elle changerait l'empreinte de l'archive à chaque analyse.
    membre = zipfile.ZipInfo(f"volume-{d['partition']}/{d['entree']}")
    membre.compress_type = zipfile.ZIP_DEFLATED
    with source.open("rb") as lu, z.open(membre, "w", force_zip64=True) as ecrit:
        while bloc := lu.read(BLOC):
            empreinte.update(bloc)
            ecrit.write(bloc)
    return empreinte.hexdigest()


def _lire_copie(constat: dict, lecteur, connu: dict, copie: Path, sha256: str) -> Iterator[dict]:
    d = constat["donnees"]
    commun = {
        "chemin": d["chemin"], "partition": d["partition"], "entree": d["entree"],
        "sha256": sha256,
    }  # fmt: skip
    if lecteur is lire_tache:
        lus = [("tache_planifiee", d["cree_le"], lire_tache(copie.read_bytes()))]
        commun |= {"cree_le": d["cree_le"], "modifie_le": d["modifie_le"]}
    else:
        lus = lecteur(copie)
    for genre, date, donnees in lus:
        yield {
            "type": genre, "date": date, "type_date": TYPES_DATE[genre] if date else None,
            "sources": constat["sources"], "donnees": connu | donnees | commun,
        }  # fmt: skip


def lire(fichiers: Iterable[dict], copier: Copier, bruts: Path, travail: Path) -> Traces:
    traces = Traces()
    travail.mkdir(exist_ok=True)
    choisis, suites = _retenir(fichiers)
    # Les tâches livrées avec Windows, plus de deux cents, passent après les autres.
    choisis.sort(key=lambda c: c[2].get("nom", "").lower().startswith("microsoft/"))
    copie, archive = travail / "copie-lue", travail / ARCHIVE
    with zipfile.ZipFile(archive, "w") as z:
        for rang, (constat, lecteur, connu) in enumerate(choisis):
            d = constat["donnees"]
            try:
                if rang >= FICHIERS_MAX or (
                    shutil.disk_usage(travail).free - RESERVE < 2 * d["octets"]
                ):
                    raise Illisible
                if not copier(d["entree"], d["partition"], copie):
                    raise Illisible
                sha256 = _ranger(z, copie, d)
                for fin in SUITES:
                    if suite := suites.get((d["partition"], d["chemin"] + fin)):
                        voisin = Path(f"{copie}{fin}")
                        if not copier(suite["entree"], suite["partition"], voisin):
                            raise Illisible
                        _ranger(z, voisin, suite)
                # Un par un : une base abîmée garde ce qui s'y lit avant le défaut.
                for lu in _lire_copie(constat, lecteur, connu, copie, sha256):
                    traces.constats.append(lu)
                if lecteur is lire_tache:
                    traces.taches += 1
                else:
                    traces.historiques += 1
            except (Illisible, sqlite3.Error, OSError):
                # pyesedb signale une base abîmée par OSError.
                traces.illisibles.append(d["chemin"])
            finally:
                for reste in travail.glob(f"{copie.name}*"):
                    reste.unlink()
    if choisis:
        archive.rename(bruts / ARCHIVE)
    return traces
