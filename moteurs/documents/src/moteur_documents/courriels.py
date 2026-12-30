"""Courriels isolés (EML, MSG), boîtes MBOX et boîtes Outlook (PST, OST)."""

import email
import email.header
import email.message
import email.utils
import io
import ipaddress
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from .lu import Illisible, Sortie, seconde
from .texte import EXTRAIT_MAX, decoder, html, liens, paragraphes, propre, rtf

COURRIEL_MAX = 256 * 1024**2
PIECES_MAX = 500


def rendre(sortie: Sortie, c: dict, corps: str, adresses: list[str], date: datetime | None,
           type_date: str, pieces: Iterator[tuple[str, object]]) -> None:  # fmt: skip
    """Un courriel, quel que soit son format, puis ses pièces jointes."""
    corps = paragraphes(corps)
    reference = {
        "sujet": propre(c.get("sujet"), 300), "de": propre(c.get("de"), 300),
        "date": date.astimezone(UTC).isoformat() if date else None,
    }  # fmt: skip
    noms = []
    for nom, lire in pieces:
        if len(noms) >= PIECES_MAX:
            sortie.note("Un courriel porte plus de 500 pièces jointes : les suivantes manquent.")
            break
        nom = propre(nom, 300) or "sans nom"
        empreinte = sortie.contenu(nom, lire, reference)
        noms.append(nom if empreinte else f"{nom} (non lue)")
    sortie.constat(
        "courriel", date, type_date,
        {
            "boite": sortie.element.place()["fichier"],
            **{k: propre(v, 8000 if k in ("a", "cc", "cci") else 2000) if isinstance(v, str) else v
               for k, v in c.items()},
            "pieces": "\n".join(noms) or None,
            "liens": "\n".join(liens(corps, adresses))[:EXTRAIT_MAX] or None,
            "texte": corps[:EXTRAIT_MAX] or None, "texte_coupe": len(corps) > EXTRAIT_MAX or None,
        },
    )  # fmt: skip


# --- Courriels au format d'Internet ---


def _entete(m: email.message.Message, nom: str) -> str | None:
    try:
        valeurs = m.get_all(nom) or []
        textes = []
        for v in valeurs[:50]:
            morceaux = email.header.decode_header(str(v))
            textes.append("".join(
                decoder(x, jeu) if isinstance(x, bytes) else x for x, jeu in morceaux
            ))  # fmt: skip
        return re.sub(r"\s*\r?\n\s+", " ", ", ".join(textes)) or None
    except Exception:
        # Le paquet email lève des erreurs variées sur un en-tête hostile.
        return None


def _date(texte: str | None) -> datetime | None:
    if not texte:
        return None
    try:
        date = email.utils.parsedate_to_datetime(texte.strip())
    except (ValueError, TypeError, IndexError, OverflowError):
        return None
    return date if date.tzinfo else date.replace(tzinfo=UTC)


def origine_ip(entetes: email.message.Message) -> str | None:
    """L'adresse de l'expéditeur si un serveur l'a notée : `X-Originating-IP`, sinon la première
    adresse publique du premier relais. Un expéditeur peut inventer les relais les plus anciens."""
    candidats = [str(x) for x in entetes.get_all("X-Originating-IP") or []]
    candidats += [str(x) for x in reversed(entetes.get_all("Received") or [])]
    for texte in candidats[:50]:
        texte = texte[:2000].partition(" by ")[0]
        for brut in re.findall(r"[\[(]([0-9a-fA-F:.]{7,45})[\])]", texte):
            try:
                adresse = ipaddress.ip_address(brut)
            except ValueError:
                continue
            if adresse.is_global:
                return str(adresse)
    return None


def _corps(m: email.message.Message) -> tuple[str, list[str], list[email.message.Message]]:
    simples, pages, adresses, pieces = [], [], [], []
    pile = [(m, 0)]
    while pile and len(pieces) + len(simples) + len(pages) < 2000:
        partie, niveau = pile.pop()
        type_ = partie.get_content_type()
        if partie.is_multipart() and type_ != "message/rfc822":
            if niveau < 50:
                pile += [(p, niveau + 1) for p in reversed(partie.get_payload())]
            continue
        joint = partie.get_filename() or partie.get_content_disposition() == "attachment"
        if joint or type_ not in ("text/plain", "text/html"):
            pieces.append(partie)
            continue
        texte = decoder(partie.get_payload(decode=True) or b"", partie.get_content_charset())
        if type_ == "text/html":
            lu, trouves = html(texte)
            pages.append(lu)
            adresses += trouves
        else:
            simples.append(texte)
    return "\n\n".join(simples if any(s.strip() for s in simples) else pages), adresses, pieces


def _pieces(parties: list[email.message.Message]) -> Iterator[tuple[str, object]]:
    for numero, p in enumerate(parties, 1):
        if p.get_content_type() == "message/rfc822":
            dedans = p.get_payload()
            contenu = dedans[0].as_bytes() if isinstance(dedans, list) and dedans else b""
            nom = "courriel joint.eml"
        else:
            contenu = p.get_payload(decode=True) or b""
            nom = f"pièce {numero} ({p.get_content_type()})"
        try:
            trouve = p.get_filename()
            if trouve:
                nom = "".join(
                    decoder(x, jeu) if isinstance(x, bytes) else x
                    for x, jeu in email.header.decode_header(trouve)
                )
        except Exception:  # noqa: S110
            pass
        yield nom, io.BytesIO(contenu).read


def internet(brut: bytes, sortie: Sortie, dossier: str | None = None) -> None:
    m = email.message_from_bytes(brut)
    corps, adresses, parties = _corps(m)
    envoye = _date(_entete(m, "Date"))
    recu = _date((_entete(m, "Received") or "").split(",  ")[0].rpartition(";")[2])
    premier = m.get_all("Received") or []
    if premier:
        recu = _date(str(premier[0]).rpartition(";")[2])
    rendre(
        sortie,
        {
            "dossier": dossier or _entete(m, "X-Folder") or _entete(m, "X-Gmail-Labels"),
            "genre": "courriel", "de": _entete(m, "From"), "a": _entete(m, "To"),
            "cc": _entete(m, "Cc"), "cci": _entete(m, "Bcc"), "sujet": _entete(m, "Subject"),
            "envoye_le": envoye.astimezone(UTC).isoformat() if envoye else None,
            "recu_le": recu.astimezone(UTC).isoformat() if recu else None,
            "identifiant": _entete(m, "Message-ID"), "adresse_ip": origine_ip(m),
            "logiciel": _entete(m, "X-Mailer") or _entete(m, "User-Agent"),
            "recupere": None,
        },
        corps, adresses, envoye or recu, "envoi" if envoye else "reception", _pieces(parties),
    )  # fmt: skip


def lire_eml(chemin: Path, sortie: Sortie) -> None:
    if chemin.stat().st_size > COURRIEL_MAX:
        raise Illisible("courriel de plus de 256 Mo")
    # Apple Mail (.emlx) écrit d'abord la taille du message, sur une ligne.
    internet(re.sub(rb"^\d+\s*\r?\n", b"", chemin.read_bytes(), count=1), sortie)


def lire_mbox(chemin: Path, sortie: Sortie) -> None:
    lignes: list[bytes] = []
    taille, lus, abimes, vide = 0, 0, 0, True

    def finir() -> None:
        nonlocal lus, abimes
        if len(lignes) < 2:
            return
        try:
            internet(b"".join(x[1:] if x.startswith(b">From ") else x for x in lignes[1:]), sortie)
            lus += 1
        except Exception:
            abimes += 1

    with chemin.open("rb") as f:
        while ligne := f.readline(1024**2):
            if vide and re.match(rb"From \S+.*\d{4}\s*$|From - ", ligne):
                finir()
                lignes, taille = [], 0
            vide = not ligne.strip()
            taille += len(ligne)
            if taille < COURRIEL_MAX:
                lignes.append(ligne)
    finir()
    if abimes:
        sortie.note(f"{abimes} courriels abîmés dans {sortie.element.nom[-100:]}.")


# --- Outlook ---

# Les propriétés MAPI gardées, par numéro.
SUJET, CLASSE, ENTETES, IDENTIFIANT = 0x0037, 0x001A, 0x007D, 0x1035
NOM_EXPEDITEUR, ADRESSE_EXPEDITEUR, SMTP_EXPEDITEUR = 0x0C1A, 0x0C1F, 0x5D01
POUR, COPIE, COPIE_CACHEE, SMTP_POUR_COMPTE = 0x0E04, 0x0E03, 0x0E02, 0x5D02
ENVOYE, RECU, CORPS, PAGE, CORPS_RTF, PAGE_CODES = 0x0039, 0x0E06, 0x1000, 0x1013, 0x1009, 0x3FFD
GENRES = (
    ("ipm.note", "courriel"), ("ipm.schedule", "invitation"), ("ipm.appointment", "rendez-vous"),
    ("ipm.contact", "contact"), ("ipm.stickynote", "note"), ("ipm.task", "tâche"),
    ("ipm.activity", "journal"), ("report", "accusé"),
)  # fmt: skip


def genre(classe: str | None) -> str:
    classe = (classe or "ipm.note").lower()
    return next((nom for debut, nom in GENRES if classe.startswith(debut)), classe[:100])


def expediteur(p: dict) -> str | None:
    nom = p.get(NOM_EXPEDITEUR)
    adresse = p.get(SMTP_EXPEDITEUR) or p.get(SMTP_POUR_COMPTE) or p.get(ADRESSE_EXPEDITEUR)
    # Exchange donne un chemin interne à la place de l'adresse.
    if adresse and adresse.lower().startswith("/o=") and nom:
        adresse = None
    if nom and adresse and adresse.lower() not in nom.lower():
        return f"{nom} <{adresse}>"
    return adresse or nom


def destinataire(nom: str | None, adresse: str | None) -> str | None:
    nom = (nom or "").strip("'\" ")
    if adresse and adresse.lower().startswith("/o=") and nom:
        adresse = None
    if nom and adresse and adresse.lower() != nom.lower():
        return f"{nom} <{adresse}>"
    return adresse or nom or None


def outlook(sortie: Sortie, p: dict, corps: tuple, dossier: str | None,
            recupere: bool | None, personnes: dict[int, list[str]],
            pieces: Iterator[tuple[str, object]]) -> None:  # fmt: skip
    """Un élément d'une boîte Outlook ou d'un fichier .msg, par ses propriétés."""
    simple, page, riche = corps
    adresses: list[str] = []
    jeu = f"cp{p[PAGE_CODES]}" if isinstance(p.get(PAGE_CODES), int) else None
    if page:
        lu, adresses = html(decoder(page, jeu, True) if isinstance(page, bytes) else page)
    texte = decoder(simple, jeu, True) if isinstance(simple, bytes) else simple or ""
    if not texte.strip():
        texte = lu if page else rtf(riche) if riche else ""
    entetes = email.message_from_string(p.get(ENTETES) or "")
    envoye = p.get(ENVOYE) or _date(_entete(entetes, "Date"))
    recu = p.get(RECU)
    rendre(
        sortie,
        {
            "dossier": dossier, "genre": genre(p.get(CLASSE)), "de": expediteur(p),
            "a": ", ".join(personnes.get(1) or []) or p.get(POUR),
            "cc": ", ".join(personnes.get(2) or []) or p.get(COPIE),
            "cci": ", ".join(personnes.get(3) or []) or p.get(COPIE_CACHEE),
            "sujet": p.get(SUJET),
            "envoye_le": envoye.astimezone(UTC).isoformat() if envoye else None,
            "recu_le": recu.astimezone(UTC).isoformat() if recu else None,
            "identifiant": p.get(IDENTIFIANT), "adresse_ip": origine_ip(entetes),
            "logiciel": _entete(entetes, "X-Mailer"), "recupere": recupere,
        },
        texte, adresses, envoye or recu, "envoi" if envoye else "reception", pieces,
    )  # fmt: skip


def filetime(valeur: int | None) -> datetime | None:
    return seconde(valeur / 10_000_000 - 11_644_473_600) if valeur else None
