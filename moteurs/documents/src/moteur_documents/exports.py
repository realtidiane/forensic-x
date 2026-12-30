"""Exports de téléphones et de comptes : Google Takeout, sauvegardes d'Android, agendas."""

import json
import re
import zlib
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta, timezone
from html import unescape
from pathlib import Path
from zoneinfo import ZoneInfo

from .bases import LIGNES_MAX, Base, _message, _ms, _texte, _visite
from .courriels import rendre
from .lu import Illisible, Sortie, seconde
from .texte import propre

TAILLE_MAX = 256 * 1024**2
RENDEZ_VOUS = "rendez_vous"


def _json(chemin: Path) -> object:
    if chemin.stat().st_size > TAILLE_MAX:
        return None
    try:
        return json.loads(chemin.read_bytes())
    except (ValueError, RecursionError):
        return None


# --- Google Takeout


def takeout(chemin: Path, sortie: Sortie) -> bool:
    """`BrowserHistory.json` et `MyActivity.json`."""
    lu = _json(chemin)
    if isinstance(lu, dict) and isinstance(lu.get("Browser History"), list):
        for x in lu["Browser History"][:LIGNES_MAX]:
            if isinstance(x, dict) and isinstance(x.get("time_usec"), int):
                _visite(sortie, "Chrome (Google Takeout)", seconde(x["time_usec"] / 1e6),
                        x.get("url"), x.get("title"))  # fmt: skip
        return True
    if not (isinstance(lu, list) and lu and isinstance(lu[0], dict)
            and {"header", "title", "time"} <= set(lu[0])):  # fmt: skip
        return False
    for x in lu[:LIGNES_MAX]:
        if isinstance(x, dict):
            try:
                quand = datetime.fromisoformat(str(x.get("time")))
            except ValueError:
                quand = None
            _visite(sortie, _activite(x.get("header")), quand, x.get("titleUrl"), x.get("title"))
    return True


def _activite(service: object) -> str:
    return f"Activité Google : {propre(_texte(service), 100) or 'service inconnu'}"


CASE = '<div class="outer-cell '
SERVICE = re.compile(r'<p class="mdl-typography--title">(.*?)<', re.S)
FAIT = re.compile(r'mdl-typography--body-1">(.*?)</div>', re.S)
RENVOI = re.compile(r'<a href="([^"]*)"')
MOIS = {
    m: n
    for n, noms in enumerate(
        ("jan janv january janvier", "feb févr february février", "mar mars march",
         "apr avr april avril", "may mai", "jun juin june", "jul juil july juillet",
         "aug août august", "sep sept september septembre", "oct october octobre",
         "nov november novembre", "dec déc december décembre"), 1,
    )
    for m in noms.split()
}  # fmt: skip
# « Mar 8, 2021, 8:02:12 PM EDT » ou « 8 mars 2021, 20:02:12 UTC+01:00 ».
QUAND = re.compile(
    r"(?:(?P<m1>[^\W\d]+)\.? (?P<j1>\d{1,2}),|(?P<j2>\d{1,2}) (?P<m2>[^\W\d]+)\.?) (?P<a>\d{4})"
    r"(?:,| à)? (?P<h>\d{1,2}):(?P<mn>\d\d):(?P<s>\d\d)\s?(?P<ap>[AP]M)?\s?(?P<f>\S+)?$"
)
FUSEAUX = {
    "UTC": 0, "GMT": 0, "WET": 0, "WEST": 1, "BST": 1, "CET": 1, "CEST": 2, "EET": 2, "EEST": 3,
    "EST": -5, "EDT": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6, "PST": -8, "PDT": -7,
}  # fmt: skip


def _quand(texte: str) -> datetime | None:
    """La date écrite par Google dans la langue du compte. Sans fuseau connu, pas de date."""
    m = QUAND.search(texte)
    mois = m and MOIS.get((m["m1"] or m["m2"]).lower())
    if not mois:
        return None
    fuseau = m["f"] or ""
    decalage = re.fullmatch(r"(?:UTC|GMT)([+-])(\d{1,2})(?::?(\d\d))?", fuseau)
    if decalage:
        minutes = int(decalage[2]) * 60 + int(decalage[3] or 0)
        minutes *= -1 if decalage[1] == "-" else 1
    elif fuseau in FUSEAUX:
        minutes = FUSEAUX[fuseau] * 60
    else:
        return None
    heure = int(m["h"])
    if m["ap"]:
        heure = heure % 12 + 12 * (m["ap"] == "PM")
    try:
        return datetime(
            int(m["a"]), mois, int(m["j1"] or m["j2"]), heure, int(m["mn"]), int(m["s"]),
            tzinfo=timezone(timedelta(minutes=minutes)),
        )  # fmt: skip
    except ValueError:
        return None


def _cases(chemin: Path) -> Iterator[str]:
    """Une page peut faire des centaines de Mo : elle est lue case par case."""
    reste = ""
    with chemin.open(encoding="utf-8", errors="replace") as f:
        while bloc := f.read(1024**2):
            *cases, reste = (reste + bloc).split(CASE)
            yield from cases
            reste = CASE + reste if cases else reste[-(1024**2) :]
            reste = reste.removeprefix(CASE)
    yield reste


def mon_activite(chemin: Path, sortie: Sortie) -> bool:
    """`MyActivity.html`, `watch-history.html`… : recherches, vidéos, pages, applications."""
    trouve = 0
    for case in _cases(chemin):
        service, fait = SERVICE.search(case), FAIT.search(case)
        if not (service and fait):
            continue
        # Le fait, parfois l'auteur de la vidéo, puis la date.
        lignes = [propre(unescape(re.sub(r"<[^>]*>", "", x)), 2000) or ""
                  for x in re.split(r"<br ?/?>", fait[1])]  # fmt: skip
        lignes = [re.sub(r"\s+", " ", x) for x in lignes if x]
        if not lignes:
            continue
        quand = _quand(lignes[-1])
        titre = " · ".join(lignes[:-1] if quand and len(lignes) > 1 else lignes)
        renvoi = RENVOI.search(fait[1])
        _visite(sortie, _activite(unescape(service[1])), quand,
                renvoi and unescape(renvoi[1]), titre)  # fmt: skip
        trouve += 1
        if trouve >= LIGNES_MAX:
            break
    return bool(trouve)


# --- Agendas


def _evenement(s: Sortie, titre: object, debut: datetime | None, fin: datetime | None, lieu: object,
               corps: object, qui: object = None, invites: object = None,
               dossier: object = None, efface: bool = False) -> None:  # fmt: skip
    details = [f"Fin : {fin.astimezone(UTC).isoformat()}" if fin else "",
               f"Lieu : {lieu}" if lieu else "", _texte(corps) or ""]  # fmt: skip
    rendre(
        s,
        {
            "genre": "rendez-vous", "sujet": _texte(titre), "de": _texte(qui),
            "a": _texte(invites), "dossier": _texte(dossier), "recupere": True if efface else None,
        },
        "\n".join(x for x in details if x), [], debut, RENDEZ_VOUS, iter(()),
    )  # fmt: skip


def _ics_date(parametres: str, valeur: str) -> datetime | None:
    m = re.fullmatch(r"(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)(Z)?)?", valeur.strip())
    if not m:
        return None
    fuseau = UTC
    if not m[7] and (nom := re.search(r"TZID=\"?([\w/+-]+)", parametres)):
        try:
            fuseau = ZoneInfo(nom[1])
        except (OSError, ValueError):
            return None
    try:
        jour = date(int(m[1]), int(m[2]), int(m[3]))
        return datetime(jour.year, jour.month, jour.day, *(int(m[i] or 0) for i in (4, 5, 6)),
                        tzinfo=fuseau)  # fmt: skip
    except ValueError:
        return None


def ics(contenu: str, sortie: Sortie) -> None:
    contenu = re.sub(r"\r?\n[ \t]", "", contenu)
    agenda = re.search(r"^X-WR-CALNAME:(.*)$", contenu, re.M)
    for fiche in re.findall(r"^BEGIN:VEVENT\r?$(.*?)^END:VEVENT", contenu, re.S | re.M)[
        :LIGNES_MAX
    ]:
        champs: dict[str, str] = {}
        dates, invites = {}, []
        # Un rappel (VALARM) a sa propre description.
        for ligne in re.sub(r"BEGIN:VALARM.*?END:VALARM", "", fiche, flags=re.S).splitlines():
            m = re.match(r"([A-Z-]+)((?:;[^:\"]*(?:\"[^\"]*\")?[^:\"]*)*):(.*)", ligne)
            if not m:
                continue
            nom, parametres, valeur = m.groups()
            if nom in ("DTSTART", "DTEND"):
                dates[nom] = _ics_date(parametres, valeur)
            elif nom == "ATTENDEE":
                invites.append(re.sub(r"^mailto:", "", valeur, flags=re.I))
            else:
                valeur = re.sub(r"\\([nN,;\\])", lambda x: "\n" if x[1] in "nN" else x[1], valeur)
                champs.setdefault(nom, valeur)
        organisateur = re.sub(r"^mailto:", "", champs.get("ORGANIZER", ""), flags=re.I)
        _evenement(sortie, champs.get("SUMMARY"), dates.get("DTSTART"), dates.get("DTEND"),
                   champs.get("LOCATION"), champs.get("DESCRIPTION"), organisateur or None,
                   ", ".join(invites[:200]) or None, agenda and agenda[1])  # fmt: skip


def agenda_android(b: Base, s: Sortie) -> bool:
    if not (b.a("Events", "title", "dtstart", "dtend", "calendar_id") and b.a("Calendars", "_id")):
        return False
    lieu, corps = b.colonne("Events", "eventLocation"), b.colonne("Events", "description")
    qui, efface = b.colonne("Events", "organizer"), b.colonne("Events", "deleted")
    nom = b.colonne("Calendars", "calendar_displayName", "displayName", "name")
    for x in b.lire(
        f"SELECT e.title, e.dtstart, e.dtend, e.{lieu} lieu, e.{corps} corps, e.{qui} qui,"  # noqa: S608
        f" e.{efface} efface, (SELECT {nom} FROM Calendars c WHERE c._id = e.calendar_id) agenda"
        " FROM Events e".replace("e.NULL", "NULL")
    ):
        _evenement(s, x["title"], _ms(x["dtstart"]), _ms(x["dtend"]), x["lieu"], x["corps"],
                   x["qui"], None, x["agenda"], x["efface"] == 1)  # fmt: skip
    return True


# --- Sauvegardes d'Android


def sauvegarde_sms(chemin: Path, sortie: Sortie) -> bool:
    """`000000_sms_backup` : les SMS qu'Android sauvegarde lui-même, en JSON compressé."""
    depli = zlib.decompressobj()
    try:
        lu = json.loads(depli.decompress(chemin.read_bytes(), TAILLE_MAX))
    except (zlib.error, ValueError, RecursionError):
        return False
    if not isinstance(lu, list):
        return False
    for x in lu[:LIGNES_MAX]:
        if not isinstance(x, dict):
            continue
        date_ = str(x.get("date") or "")
        qui = x.get("address") or ", ".join(map(str, x.get("recipients") or []))
        _message(sortie, "SMS (sauvegarde Android)", str(x.get("type")) != "1",
                 _ms(int(date_)) if date_.isdecimal() else None, qui,
                 x.get("body") or x.get("mms_body") or x.get("sub"))  # fmt: skip
    return True


ENTETE_AB = b"ANDROID BACKUP\n"


def sauvegarde_adb(chemin: Path, sortie: Sortie) -> None:
    """Un fichier .ab : quatre lignes de texte, puis une archive TAR compressée."""
    with chemin.open("rb") as f:
        _, _, compresse, chiffrement = (f.readline(100).strip() for _ in range(4))
        if chiffrement != b"none":
            raise Illisible("sauvegarde Android chiffrée par un mot de passe")
        if compresse != b"1":
            sortie.contenu("sauvegarde.tar", f.read)
            return
        depli = zlib.decompressobj()

        def blocs(taille: int) -> bytes:
            while not depli.eof:
                brut = depli.unconsumed_tail or f.read(64 * 1024)
                if not brut:
                    break
                if lu := depli.decompress(brut, taille):
                    return lu
            return b""

        try:
            sortie.contenu("sauvegarde.tar", blocs)
        except zlib.error as e:
            raise Illisible("sauvegarde Android abîmée") from e
