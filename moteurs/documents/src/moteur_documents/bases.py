"""Bases SQLite connues : messages, appels, contacts et historiques, surtout de téléphones."""

import contextlib
import json
import plistlib
import re
import sqlite3
import struct
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

from .lu import Illisible, Sortie, seconde
from .sqlite_libre import recuperer
from .texte import decoder, propre

LIGNES_MAX = 300_000
DUREE_MAX = 300
APPLE = 978_307_200
MUETS = "status@broadcast"


class Base:
    def __init__(self, connexion: sqlite3.Connection) -> None:
        self.c = connexion
        self.colonnes: dict[str, set[str]] = {}
        noms = [
            x[0] for x in connexion.execute("SELECT name FROM sqlite_master WHERE type='table'")
        ]
        for nom in noms[:2000]:
            with contextlib.suppress(sqlite3.Error):
                cite = str(nom).replace('"', '""')
                self.colonnes[nom] = {
                    x[1] for x in connexion.execute(f'PRAGMA table_info("{cite}")')
                }  # fmt: skip

    def a(self, table: str, *colonnes: str) -> bool:
        return set(colonnes) <= self.colonnes.get(table, set())

    def lire(self, requete: str) -> Iterator[sqlite3.Row]:
        """Une base abîmée rend ce qui précède la page abîmée."""
        try:
            for numero, ligne in enumerate(self.c.execute(requete)):
                if numero >= LIGNES_MAX:
                    return
                yield ligne
        except sqlite3.Error as e:
            raise Illisible("base SQLite abîmée, lue en partie") from e

    def colonne(self, table: str, *noms: str) -> str:
        """La première colonne présente : les applications en changent selon leur version."""
        return next((n for n in noms if n in self.colonnes.get(table, set())), "NULL")


def _texte(v: object) -> str | None:
    return decoder(v) if isinstance(v, bytes) else None if v is None else str(v)


def _apple(v: object) -> datetime | None:
    """Secondes ou nanosecondes depuis 2001."""
    if not isinstance(v, int | float) or not v:
        return None
    return seconde((v / 1e9 if abs(v) > 1e11 else v) + APPLE)


def _ms(v: object) -> datetime | None:
    if not isinstance(v, int | float) or not v:
        return None
    return seconde(v / 1000 if abs(v) > 1e11 else v)


def _message(s: Sortie, application: str, envoye: object, quand: datetime | None,
             correspondant: object, corps: object, **autres: object) -> None:  # fmt: skip
    s.constat(
        "message", quand, "envoi" if envoye else "reception",
        {
            "application": application, "sens": "envoyé" if envoye else "reçu",
            "correspondant": propre(_texte(correspondant), 1000),
            "texte": propre(_texte(corps), 20_000), "fichier": s.element.place()["fichier"],
            **{k: propre(_texte(v), 1000) if not isinstance(v, bool) else v
               for k, v in autres.items()},
        },
    )  # fmt: skip


def _appel(s: Sortie, application: str, sens: str, quand: datetime | None, correspondant: object,
           nom: object, duree: object, repondu: bool | None = None) -> None:  # fmt: skip
    s.constat(
        "appel", quand, "appel",
        {
            "application": application, "sens": sens,
            "correspondant": propre(_texte(correspondant), 300), "nom": propre(_texte(nom), 300),
            "duree_s": round(duree) if isinstance(duree, int | float) else None,
            "repondu": repondu, "fichier": s.element.place()["fichier"],
        },
    )  # fmt: skip


def _contact(s: Sortie, application: str, nom: object, valeurs: list[object]) -> None:
    valeurs = [v for v in dict.fromkeys(propre(_texte(x), 500) for x in valeurs) if v]
    if nom or valeurs:
        s.constat(
            "contact", None, None,
            {
                "application": application, "nom": propre(_texte(nom), 500),
                "coordonnees": "\n".join(valeurs[:50]) or None,
                "fichier": s.element.place()["fichier"],
            },
        )  # fmt: skip


def android_sms(b: Base, s: Sortie) -> bool:
    if not b.a("sms", "address", "date", "type", "body"):
        return False
    for x in b.lire("SELECT address, date, type, body FROM sms"):
        _message(s, "SMS", x["type"] != 1, _ms(x["date"]), x["address"], x["body"])
    if (
        b.a("pdu", "_id", "date", "msg_box")
        and b.a("part", "mid", "text")
        and b.a("addr", "msg_id")
    ):
        for x in b.lire(
            "SELECT date, msg_box, sub,"
            " (SELECT group_concat(text, char(10)) FROM part WHERE mid = pdu._id"
            "  AND text IS NOT NULL AND ct = 'text/plain') corps,"
            " (SELECT group_concat(address, ', ') FROM addr WHERE msg_id = pdu._id"
            "  AND address != 'insert-address-token') qui,"
            " (SELECT group_concat(coalesce(cl, name, ct), ', ') FROM part WHERE mid = pdu._id"
            "  AND ct NOT IN ('text/plain', 'application/smil')) pieces FROM pdu"
        ):
            _message(s, "MMS", x["msg_box"] != 1, _ms((x["date"] or 0) * 1000), x["qui"],
                     x["corps"] or x["sub"], pieces=x["pieces"])  # fmt: skip
    return True


def android_messages(b: Base, s: Sortie) -> bool:
    """Google Messages (bugle_db) garde aussi les conversations RCS."""
    if not (b.a("messages", "sender_id", "sent_timestamp") and b.a("parts", "message_id", "text")
            and b.a("participants", "normalized_destination")):  # fmt: skip
        return False
    for x in b.lire(
        "SELECT p.text corps, m.received_timestamp r, m.sent_timestamp e, q.sub_id moi,"
        " q.normalized_destination qui, c.name fil FROM parts p JOIN messages m"
        " ON m._id = p.message_id LEFT JOIN participants q ON q._id = m.sender_id"
        " LEFT JOIN conversations c ON c._id = m.conversation_id WHERE p.text IS NOT NULL"
    ):
        envoye = isinstance(x["moi"], int) and x["moi"] >= 0
        _message(s, "Google Messages", envoye, _ms(x["e"] or x["r"]),
                 x["fil"] if envoye else x["qui"], x["corps"], conversation=x["fil"])  # fmt: skip
    return True


def android_appels(b: Base, s: Sortie) -> bool:
    if not b.a("calls", "number", "date", "duration", "type"):
        return False
    sens = {1: "reçu", 2: "émis", 3: "manqué", 4: "messagerie", 5: "rejeté", 6: "bloqué"}
    nom = b.colonne("calls", "name")
    for x in b.lire(f"SELECT number, date, duration, type, {nom} nom FROM calls"):  # noqa: S608
        _appel(s, "Téléphone", sens.get(x["type"], "inconnu"), _ms(x["date"]), x["number"],
               x["nom"], x["duration"], None if x["type"] in (1, 2) else False)  # fmt: skip
    return True


def android_contacts(b: Base, s: Sortie) -> bool:
    if not (b.a("raw_contacts", "_id", "display_name")
            and b.a("data", "raw_contact_id", "mimetype_id", "data1")
            and b.a("mimetypes", "mimetype")):  # fmt: skip
        return False
    efface = b.colonne("raw_contacts", "deleted")
    noms, valeurs = {}, {}
    for x in b.lire(f"SELECT _id, display_name, {efface} efface FROM raw_contacts"):  # noqa: S608
        noms[x["_id"]] = f"{x['display_name'] or ''}{' (effacé)' if x['efface'] == 1 else ''}"
    for x in b.lire(
        "SELECT raw_contact_id r, data1, mimetype FROM data JOIN mimetypes"
        " ON mimetypes._id = data.mimetype_id WHERE mimetype LIKE '%/phone_v2'"
        " OR mimetype LIKE '%/email_v2' OR mimetype LIKE '%/note' OR mimetype LIKE '%/im'"
        " OR mimetype LIKE '%/postal-address_v2' OR mimetype LIKE '%whatsapp.profile'"
    ):
        valeurs.setdefault(x["r"], []).append(x["data1"])
    for numero, nom in noms.items():
        _contact(s, "Contacts Android", nom, valeurs.get(numero, []))
    return True


def ios_messages(b: Base, s: Sortie) -> bool:
    if not (b.a("message", "text", "date", "is_from_me", "handle_id") and b.a("handle", "id")):
        return False
    riche = b.colonne("message", "attributedBody")
    for x in b.lire(
        f"SELECT m.text, m.date, m.is_from_me moi, m.service, h.id qui, m.{riche} riche"  # noqa: S608
        " FROM message m LEFT JOIN handle h ON h.ROWID = m.handle_id"
        if riche != "NULL" else
        "SELECT m.text, m.date, m.is_from_me moi, m.service, h.id qui, NULL riche"
        " FROM message m LEFT JOIN handle h ON h.ROWID = m.handle_id"
    ):  # fmt: skip
        corps = x["text"]
        if not corps and isinstance(x["riche"], bytes):
            # iOS 16 ne garde souvent que le texte mis en forme, dans un objet sérialisé.
            m = re.search(rb"NSString\x01.{1,3}\+(?:\x81(..)|(.))", x["riche"], re.S)
            if m:
                taille = int.from_bytes(m.group(1) or m.group(2), "little")
                corps = x["riche"][m.end() : m.end() + taille]
        _message(s, _texte(x["service"]) or "Messages iOS", x["moi"], _apple(x["date"]), x["qui"],
                 corps)  # fmt: skip
    return True


def ios_appels(b: Base, s: Sortie) -> bool:
    if not b.a("ZCALLRECORD", "ZDATE", "ZDURATION", "ZORIGINATED", "ZADDRESS"):
        return False
    nom, rep = b.colonne("ZCALLRECORD", "ZNAME"), b.colonne("ZCALLRECORD", "ZANSWERED")
    for x in b.lire(
        f"SELECT ZDATE, ZDURATION, ZORIGINATED o, ZADDRESS a, {nom} nom, {rep} rep"  # noqa: S608
        " FROM ZCALLRECORD"
    ):
        repondu = None if x["rep"] is None else bool(x["rep"])
        sens = "émis" if x["o"] else "manqué" if repondu is False else "reçu"
        _appel(s, "Téléphone iOS", sens, _apple(x["ZDATE"]), x["a"], x["nom"], x["ZDURATION"],
               repondu)  # fmt: skip
    return True


def ios_contacts(b: Base, s: Sortie) -> bool:
    if not (
        b.a("ABPerson", "ROWID", "First", "Last") and b.a("ABMultiValue", "record_id", "value")
    ):
        return False
    valeurs: dict = {}
    for x in b.lire("SELECT record_id r, value FROM ABMultiValue"):
        valeurs.setdefault(x["r"], []).append(x["value"])
    for x in b.lire("SELECT ROWID r, First f, Last l, Organization o FROM ABPerson"):
        nom = " ".join(_texte(v) for v in (x["f"], x["l"]) if v) or x["o"]
        _contact(s, "Contacts iOS", nom, valeurs.get(x["r"], []))
    return True


def whatsapp(b: Base, s: Sortie) -> bool:
    if b.a("messages", "key_remote_jid", "key_from_me", "data", "timestamp"):
        for x in b.lire("SELECT key_remote_jid j, key_from_me m, data, timestamp t FROM messages"):
            if x["data"] and x["j"] != MUETS:
                _message(s, "WhatsApp", x["m"], _ms(x["t"]), x["j"], x["data"])
        return True
    if (b.a("message", "chat_row_id", "from_me", "text_data", "timestamp")
            and b.a("chat", "jid_row_id") and b.a("jid", "raw_string")):  # fmt: skip
        for x in b.lire(
            "SELECT m.from_me moi, m.text_data corps, m.timestamp t, j.raw_string fil,"
            " e.raw_string qui FROM message m LEFT JOIN chat c ON c._id = m.chat_row_id"
            " LEFT JOIN jid j ON j._id = c.jid_row_id"
            " LEFT JOIN jid e ON e._id = m.sender_jid_row_id"
            " WHERE m.text_data IS NOT NULL"
        ):
            _message(s, "WhatsApp", x["moi"], _ms(x["t"]), x["qui"] or x["fil"], x["corps"],
                     conversation=x["fil"])  # fmt: skip
        return True
    if b.a("ZWAMESSAGE", "ZTEXT", "ZISFROMME", "ZMESSAGEDATE", "ZFROMJID", "ZTOJID"):
        for x in b.lire("SELECT ZTEXT, ZISFROMME m, ZMESSAGEDATE d, ZFROMJID f, ZTOJID t"
                        " FROM ZWAMESSAGE WHERE ZTEXT IS NOT NULL"):  # fmt: skip
            _message(
                s, "WhatsApp", x["m"], _apple(x["d"]), x["t"] if x["m"] else x["f"], x["ZTEXT"]
            )
        return True
    return False


def skype(b: Base, s: Sortie) -> bool:
    if not b.a("Messages", "author", "body_xml", "timestamp", "chatname"):
        return False
    moi = (
        {x[0] for x in b.lire("SELECT skypename FROM Accounts")} if "Accounts" in b.colonnes else ()
    )
    qui = b.colonne("Messages", "dialog_partner")
    for x in b.lire(
        f"SELECT author, body_xml, timestamp t, chatname, {qui} qui FROM Messages"  # noqa: S608
        " WHERE body_xml IS NOT NULL"
    ):
        envoye = x["author"] in moi
        _message(s, "Skype", envoye, seconde(x["t"]), x["qui"] if envoye else x["author"],
                 x["body_xml"], conversation=x["chatname"])  # fmt: skip
    if b.a("Contacts", "skypename", "fullname"):
        for x in b.lire("SELECT skypename, fullname FROM Contacts"):
            _contact(s, "Skype", x["fullname"] or x["skypename"], [x["skypename"]])
    return True


def messenger(b: Base, s: Sortie) -> bool:
    if not b.a("messages", "text", "sender", "timestamp_ms", "thread_key"):
        return False
    for x in b.lire("SELECT text, sender, timestamp_ms t, thread_key f FROM messages"
                    " WHERE text IS NOT NULL"):  # fmt: skip
        try:
            qui = json.loads(x["sender"] or "{}")
        except ValueError:
            qui = {}
        qui = qui if isinstance(qui, dict) else {}
        # Le fil « ONE_TO_ONE:correspondant:moi » dit qui est le propriétaire.
        moi = str(x["f"]).rpartition(":")[2] if str(x["f"]).startswith("ONE_TO_ONE") else None
        envoye = bool(moi) and str(qui.get("user_key", "")).endswith(f":{moi}")
        _message(s, "Messenger", envoye, _ms(x["t"]), qui.get("name") or qui.get("user_key"),
                 x["text"], conversation=x["f"])  # fmt: skip
    return True


def _visite(s: Sortie, navigateur: str, quand: datetime | None, adresse: object, titre: object,
            visites: object = None) -> None:  # fmt: skip
    s.constat(
        "visite_web", quand, "visite",
        {
            "adresse": propre(_texte(adresse), 8000), "titre": propre(_texte(titre), 2000),
            "visites": visites if isinstance(visites, int) else None, "utilisateur": None,
            "navigateur": navigateur, "profil": None, "chemin": s.element.place()["fichier"],
        },
    )  # fmt: skip


def chromium(b: Base, s: Sortie) -> bool:
    if not (b.a("urls", "url", "title", "visit_count") and b.a("visits", "url", "visit_time")):
        return False
    for x in b.lire("SELECT u.url, u.title, u.visit_count n, v.visit_time t FROM visits v"
                    " JOIN urls u ON u.id = v.url"):  # fmt: skip
        quand = seconde((x["t"] or 0) / 1e6 - 11_644_473_600)
        _visite(s, "Chrome ou proche", quand, x["url"], x["title"], x["n"])
    chaines = b.a("downloads_url_chains", "id", "chain_index", "url")
    if b.a("downloads", "id", "start_time", "total_bytes") and chaines:
        cible = b.colonne("downloads", "target_path", "current_path")
        for x in b.lire(
            f"SELECT start_time t, total_bytes o, {cible} cible,"  # noqa: S608
            " (SELECT url FROM downloads_url_chains c WHERE c.id = downloads.id"
            "  ORDER BY chain_index DESC LIMIT 1) url FROM downloads"
        ):
            s.constat(
                "telechargement_web", seconde((x["t"] or 0) / 1e6 - 11_644_473_600),
                "telechargement",
                {
                    "adresse": propre(_texte(x["url"]), 8000),
                    "cible": propre(_texte(x["cible"]), 2000),
                    "octets": x["o"] if isinstance(x["o"], int) else None, "complet": None,
                    "page": None, "utilisateur": None, "navigateur": "Chrome ou proche",
                    "profil": None, "chemin": s.element.place()["fichier"],
                },
            )  # fmt: skip
    return True


def firefox(b: Base, s: Sortie) -> bool:
    if not (b.a("moz_places", "url", "title", "visit_count")
            and b.a("moz_historyvisits", "place_id", "visit_date")):  # fmt: skip
        return False
    for x in b.lire("SELECT p.url, p.title, p.visit_count n, v.visit_date t"
                    " FROM moz_historyvisits v"
                    " JOIN moz_places p ON p.id = v.place_id"):  # fmt: skip
        _visite(s, "Firefox", seconde((x["t"] or 0) / 1e6), x["url"], x["title"], x["n"])
    return True


def safari(b: Base, s: Sortie) -> bool:
    if not (b.a("history_items", "url") and b.a("history_visits", "history_item", "visit_time")):
        return False
    titre = b.colonne("history_visits", "title")
    colonne = titre if titre == "NULL" else f"v.{titre}"
    for x in b.lire(f"SELECT i.url, v.visit_time t, {colonne} titre"  # noqa: S608
                    " FROM history_visits v"
                    " JOIN history_items i ON i.id = v.history_item"):  # fmt: skip
        _visite(s, "Safari", _apple(x["t"]), x["url"], x["titre"])
    return True


def google_drive(b: Base, s: Sortie) -> bool:
    """`snapshot.db` de Google Drive : les fichiers du compte en ligne."""
    if not b.a("cloud_entry", "doc_id", "filename", "modified", "size", "checksum"):
        return False
    cree = b.colonne("cloud_entry", "created")
    for x in b.lire(f"SELECT filename, modified m, {cree} c, size, checksum, removed, shared"  # noqa: S608
                    " FROM cloud_entry"):  # fmt: skip
        s.constat(
            "fichier_en_ligne", seconde(x["c"] or x["m"]), "ajout",
            {
                "service": "Google Drive", "action": "présent dans le compte",
                "nom": propre(_texte(x["filename"]), 1000), "octets": x["size"],
                "md5": x["checksum"], "modifie_le": (seconde(x["m"]) or None)
                and seconde(x["m"]).isoformat(), "partage": bool(x["shared"]),
                "compte": None, "fichier": s.element.place()["fichier"],
            },
        )  # fmt: skip
    return True


LECTEURS: tuple[Callable[[Base, Sortie], bool], ...] = (
    android_sms, android_messages, android_appels, android_contacts, ios_messages, ios_appels,
    ios_contacts, whatsapp, skype, messenger, chromium, firefox, safari, google_drive,
)  # fmt: skip


def lire_base(chemin: Path, sortie: Sortie) -> bool:
    """Vrai si la base est connue. Un journal d'écriture (`-wal`) posé à côté est pris en compte."""
    mode = "ro" if Path(f"{chemin}-wal").exists() else "ro&immutable=1"
    fin = time.monotonic() + DUREE_MAX
    connue = False
    try:
        with contextlib.closing(sqlite3.connect(f"file:{chemin}?mode={mode}", uri=True)) as c:
            c.row_factory = sqlite3.Row
            c.text_factory = lambda x: x.decode("utf-8", "replace")
            c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 64 * 1024**2)
            c.set_progress_handler(lambda: time.monotonic() > fin, 100_000)
            # Un schéma hostile ne peut pas appeler de fonction dangereuse.
            c.execute("PRAGMA trusted_schema = OFF")
            b = Base(c)
            sortie.vus = set()
            for lecteur in LECTEURS:
                connue |= lecteur(b, sortie)
            if connue:
                _effacees(chemin, sortie)
    except sqlite3.Error as e:
        raise Illisible("base SQLite abîmée ou chiffrée") from e
    return connue


def _effacees(chemin: Path, sortie: Sortie) -> None:
    """Relit la base avec les seules lignes retrouvées dans ses zones libres."""
    retrouvees = sortie.travail / "lignes-effacees.db"
    retrouvees.unlink(missing_ok=True)
    try:
        if not recuperer(chemin, retrouvees):
            return
        with contextlib.closing(sqlite3.connect(retrouvees)) as c:
            c.row_factory = sqlite3.Row
            sortie.commun = {"recupere": True}
            for lecteur in LECTEURS:
                # Une ligne retrouvée peut manquer d'un champ que le lecteur attend.
                with contextlib.suppress(Illisible, TypeError, ValueError):
                    lecteur(Base(c), sortie)
    except (sqlite3.Error, IndexError, ValueError, struct.error, RecursionError):
        sortie.note(f"{sortie.element.nom[-100:]} : lignes effacées illisibles.")
    finally:
        sortie.commun = {}
        retrouvees.unlink(missing_ok=True)


# --- Fichiers texte connus ---


def vcard(contenu: str, sortie: Sortie) -> None:
    contenu = re.sub(r"\r?\n[ \t]", "", contenu)
    for fiche in re.findall(r"BEGIN:VCARD(.*?)END:VCARD", contenu, re.S | re.I)[:100_000]:
        nom, valeurs = None, []
        for ligne in fiche.splitlines():
            champ, _, valeur = ligne.partition(":")
            champ = champ.split(";")[0].rpartition(".")[2].upper()
            if champ == "FN" or (champ == "N" and not nom):
                nom = valeur.replace(";", " ").strip()
            elif champ in ("TEL", "EMAIL", "ADR", "ORG", "NOTE", "URL", "BDAY"):
                valeurs.append(valeur.replace("\\,", ",").strip("; "))
        _contact(sortie, "vCard", nom, valeurs)


SYNC = re.compile(
    r"^(?P<quand>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(?P<ms>\d+) (?P<fuseau>[+-]\d{4}) \w+ .*?"
    r"(?P<evenement>RawEvent\((?P<action>CREATE|DELETE|MODIFY|MOVE|RENAME),? ?(?P<detail>.*)\)"
    r"|Initializing User instance with new credentials\W+(?P<compte>\S+@\S+)|Signing Out)"
)


def google_sync(chemin: Path, sortie: Sortie) -> bool:
    """`sync_log.log` de Google Drive : fichiers envoyés, effacés, et sous quel compte."""
    compte, vus = None, set()
    noms = {"CREATE": "création", "DELETE": "suppression", "MODIFY": "modification",
            "MOVE": "déplacement", "RENAME": "renommage"}  # fmt: skip
    with chemin.open("rb") as f:
        while ligne := f.readline(64 * 1024):
            m = SYNC.search(ligne.decode("utf-8", "replace"))
            if not m:
                continue
            # Les mêmes événements sont répétés à chaque étape de leur traitement.
            try:
                quand = datetime.strptime(f"{m['quand']} {m['fuseau']}", "%Y-%m-%d %H:%M:%S %z")
            except ValueError:
                continue
            detail, chemin_lu = m["detail"] or "", None
            if m["action"]:
                trouve = re.search(r"path=u?(['\"])(.*?)\1", detail)
                chemin_lu = trouve and trouve.group(2).replace("\\\\", "\\").removeprefix("\\\\?\\")
                action = f"{noms[m['action']]} dans le dossier synchronisé"
            elif m["compte"]:
                compte, action = propre(m["compte"], 300), "connexion du compte"
            else:
                action = "déconnexion du compte"
            cle = (quand, action, chemin_lu)
            if cle in vus:
                continue
            vus.add(cle)
            sortie.constat(
                "fichier_en_ligne", quand.astimezone(UTC), "activite",
                {
                    "service": "Google Drive", "action": action, "nom": propre(chemin_lu),
                    "octets": None, "md5": None, "modifie_le": None, "partage": None,
                    "compte": compte, "fichier": sortie.element.place()["fichier"],
                },
            )  # fmt: skip
    return bool(vus)


def google_takeout(chemin: Path, sortie: Sortie) -> bool:
    """`BrowserHistory.json` d'un export Google Takeout."""
    if chemin.stat().st_size > 256 * 1024**2:
        return False
    try:
        lu = json.loads(chemin.read_bytes())
    except (ValueError, RecursionError):
        return False
    lignes = lu.get("Browser History") if isinstance(lu, dict) else None
    if not isinstance(lignes, list):
        return False
    for x in lignes[:LIGNES_MAX]:
        if isinstance(x, dict) and isinstance(x.get("time_usec"), int):
            _visite(sortie, "Chrome (Google Takeout)", seconde(x["time_usec"] / 1e6), x.get("url"),
                    x.get("title"))  # fmt: skip
    return True


def liste_apple(chemin: Path) -> str:
    """Une liste de propriétés Apple, en texte."""
    try:
        lu = plistlib.loads(chemin.read_bytes())
    except Exception as e:
        raise Illisible("liste de propriétés abîmée") from e
    return json.dumps(lu, ensure_ascii=False, indent=1, default=str)[:200_000]
