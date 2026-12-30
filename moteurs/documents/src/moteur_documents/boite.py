"""Boîtes Outlook (PST, OST) avec libpff, courriels effacés de la zone libre compris."""

import contextlib
import ctypes
import mmap
from collections.abc import Iterator
from datetime import UTC
from pathlib import Path

import pypff

from .courriels import (
    ADRESSE_EXPEDITEUR,
    CLASSE,
    COPIE,
    COPIE_CACHEE,
    CORPS,
    ENTETES,
    ENVOYE,
    IDENTIFIANT,
    NOM_EXPEDITEUR,
    PAGE,
    PAGE_CODES,
    POUR,
    RECU,
    SMTP_EXPEDITEUR,
    SMTP_POUR_COMPTE,
    SUJET,
    destinataire,
    outlook,
)
from .lu import Illisible, Sortie
from .zone_libre import chercher, empreinte

DOSSIERS_MAX = 100_000
TEXTES = frozenset((
    CLASSE, ENTETES, IDENTIFIANT, NOM_EXPEDITEUR, ADRESSE_EXPEDITEUR, SMTP_EXPEDITEUR,
    SMTP_POUR_COMPTE, POUR, COPIE, COPIE_CACHEE,
))  # fmt: skip


def _essayer(objet: object, nom: str) -> object:
    """Une propriété absente ou abîmée lève une erreur : elle vaut alors None."""
    try:
        return getattr(objet, nom)
    except (OSError, MemoryError, ValueError, OverflowError):
        return None


def _entrees(objet: object, voulues: frozenset[int]) -> dict:
    lues: dict = {}
    for ensemble in _essayer(objet, "record_sets") or ():
        for i in range(ensemble.number_of_entries):
            try:
                e = ensemble.get_entry(i)
                numero, type_ = e.entry_type, e.value_type
                if numero in voulues and numero not in lues:
                    if type_ in (0x1E, 0x1F):
                        lues[numero] = e.get_data_as_string()
                    elif type_ == 0x03:
                        lues[numero] = e.get_data_as_integer()
            except (OSError, ValueError, TypeError):
                continue
    return lues


def _personnes(message: object) -> dict[int, list[str]]:
    rangs: dict[int, list[str]] = {}
    tables = _essayer(message, "recipients")
    for ensemble in (_essayer(tables, "record_sets") if tables else None) or ():
        ligne: dict = {}
        for i in range(ensemble.number_of_entries):
            try:
                e = ensemble.get_entry(i)
                if e.entry_type in (0x3001, 0x3003, 0x39FE) and e.value_type in (0x1E, 0x1F):
                    ligne[e.entry_type] = e.get_data_as_string()
                elif e.entry_type == 0x0C15:
                    ligne[0x0C15] = e.get_data_as_integer()
            except (OSError, ValueError, TypeError):
                continue
        qui = destinataire(ligne.get(0x3001), ligne.get(0x39FE) or ligne.get(0x3003))
        if qui:
            rangs.setdefault(ligne.get(0x0C15) or 1, []).append(qui)
    return rangs


def _pieces(message: object, sortie: Sortie) -> Iterator[tuple[str, object]]:
    for i in range(_essayer(message, "number_of_attachments") or 0):
        try:
            piece = message.get_attachment(i)
            nom = _entrees(piece, frozenset((0x3707, 0x3704, 0x3001)))
            taille = piece.get_size()
        except (OSError, ValueError, TypeError):
            sortie.note("Des pièces jointes abîmées n'ont pas été lues.")
            continue
        nom = nom.get(0x3707) or nom.get(0x3704) or nom.get(0x3001) or f"pièce {i + 1}"
        reste = taille

        def lire(n: int, piece: object = piece) -> bytes:
            nonlocal reste
            try:
                bloc = piece.read_buffer(min(n, reste)) if reste > 0 else b""
            except OSError:
                sortie.note("Des pièces jointes n'ont été lues qu'en partie.")
                bloc = b""
            reste -= len(bloc)
            return bloc

        yield nom, lire


def _message(m: object, sortie: Sortie, dossier: str | None, recupere: bool) -> None:
    p = _entrees(m, TEXTES | {PAGE_CODES})
    p[SUJET] = _essayer(m, "subject")
    p[NOM_EXPEDITEUR] = p.get(NOM_EXPEDITEUR) or _essayer(m, "sender_name")
    p[ENVOYE], p[RECU] = _essayer(m, "client_submit_time"), _essayer(m, "delivery_time")
    for quand in (ENVOYE, RECU):
        # libpff rend des dates UTC sans fuseau.
        if p[quand] and not p[quand].tzinfo:
            p[quand] = p[quand].replace(tzinfo=UTC)
        if p[quand] and p[quand].year < 1971:
            p[quand] = None
    corps = tuple(_essayer(m, x) for x in ("plain_text_body", "html_body", "rtf_body"))
    # La zone libre rend aussi des morceaux sans rien d'un message.
    if recupere and not (p[SUJET] or any(corps)):
        return
    outlook(sortie, p, corps, dossier, recupere or None, _personnes(m), _pieces(m, sortie))


def _elements(dossier: object, sortie: Sortie, nom: str | None, recupere: bool) -> int:
    lus = 0
    for i in range(_essayer(dossier, "number_of_sub_messages") or 0):
        try:
            _message(dossier.get_sub_message(i), sortie, nom, recupere)
            lus += 1
        except (OSError, ValueError, TypeError, OverflowError):
            sortie.note("Des courriels abîmés n'ont pas été lus.")
    return lus


def lire_boite(chemin: Path, sortie: Sortie) -> None:
    f = pypff.file()
    try:
        f.open(str(chemin))
    except OSError as e:
        raise Illisible("boîte Outlook abîmée ou d'une version inconnue") from e
    pile = [(f.get_root_folder(), "")]
    vus = 0
    while pile and vus < DOSSIERS_MAX:
        dossier, parent = pile.pop()
        vus += 1
        nom = f"{parent}/{_essayer(dossier, 'name') or ''}".strip("/")
        _elements(dossier, sortie, nom or None, False)
        for i in reversed(range(_essayer(dossier, "number_of_sub_folders") or 0)):
            try:
                pile.append((dossier.get_sub_folder(i), nom))
            except OSError:
                sortie.note("Des dossiers abîmés d'une boîte n'ont pas été lus.")
    for i in range(_essayer(f, "number_of_orphan_items") or 0):
        try:
            element = f.get_orphan_item(i)
            if isinstance(element, pypff.message):
                _message(element, sortie, "(élément orphelin)", True)
        except (OSError, ValueError, TypeError):
            continue
    f.close()


def recuperer(chemin: Path, sortie: Sortie) -> None:
    """Les courriels effacés pour de bon, tant que leur place n'a pas été réutilisée. Le moteur
    lance ceci à part, après la lecture ordinaire, pour qu'un arrêt brutal ne coûte rien."""
    f = pypff.file()
    f.open(str(chemin))
    connus: set = set()
    pile = [f.get_root_folder()]
    while pile:
        dossier = pile.pop()
        for i in range(_essayer(dossier, "number_of_sub_messages") or 0):
            try:
                m = dossier.get_sub_message(i)
            except OSError:
                continue
            connus.add(empreinte(*(_essayer(m, x) for x in (
                "subject", "client_submit_time", "delivery_time"
            ))))  # fmt: skip
        for i in range(_essayer(dossier, "number_of_sub_folders") or 0):
            with contextlib.suppress(OSError):
                pile.append(dossier.get_sub_folder(i))
    f.close()
    with chemin.open("rb") as g, mmap.mmap(g.fileno(), 0, access=mmap.ACCESS_READ) as octets:
        for p in chercher(octets, ctypes.CDLL(pypff.__file__), connus):
            corps = p.get(CORPS), p.get(PAGE), None
            outlook(sortie, p, corps, "(zone libre)", True, {}, iter(()))
