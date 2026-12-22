"""Journal chaîné : chaque entrée contient l'empreinte de la précédente."""

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import psycopg
from psycopg.rows import class_row
from psycopg.types.json import Jsonb

from .erreurs import ErreurRegistre

ORIGINE = "0" * 64
_VERROU = 0x46584A31


@dataclass(frozen=True)
class Entree:
    sequence: int
    affaire_id: UUID | None
    preuve_id: UUID | None
    acteur: str
    action: str
    motif: str
    date_utc: datetime
    details: dict
    empreinte_precedente: str
    empreinte: str


@dataclass(frozen=True)
class Anomalie:
    code: str
    message: str


def calculer(
    sequence: int,
    affaire_id: UUID | None,
    preuve_id: UUID | None,
    acteur: str,
    action: str,
    motif: str,
    date_utc: datetime,
    details: dict,
    empreinte_precedente: str,
) -> str:
    contenu = {
        "sequence": sequence,
        "affaire_id": str(affaire_id) if affaire_id else None,
        "preuve_id": str(preuve_id) if preuve_id else None,
        "acteur": acteur,
        "action": action,
        "motif": motif,
        "date_utc": date_utc.astimezone(UTC).isoformat(timespec="microseconds"),
        "details": details,
        "empreinte_precedente": empreinte_precedente,
    }
    texte = json.dumps(contenu, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(texte.encode()).hexdigest()


def verrouiller(conn: psycopg.Connection) -> None:
    """Une seule écriture à la fois, jusqu'à la fin de la transaction."""
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (_VERROU,))


def ajouter(
    conn: psycopg.Connection,
    *,
    acteur: str,
    action: str,
    motif: str,
    affaire_id: UUID | None = None,
    preuve_id: UUID | None = None,
    details: dict[str, str | int | bool | None] | None = None,
) -> Entree:
    details = details or {}
    # Un nombre à virgule peut changer d'écriture dans la base et fausser l'empreinte.
    if any(not isinstance(v, str | int | bool | None) for v in details.values()):
        raise TypeError("Les détails du journal sont des textes, entiers, booléens ou None.")
    if not acteur.strip():
        raise ErreurRegistre("L'acteur est obligatoire.")
    with conn.transaction():
        verrouiller(conn)
        tete = conn.execute(
            "SELECT sequence, empreinte FROM registre.entree_journal ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        sequence, precedente = (tete[0] + 1, tete[1]) if tete else (1, ORIGINE)
        champs = (
            sequence, affaire_id, preuve_id, acteur, action, motif, datetime.now(UTC), details,
            precedente,
        )  # fmt: skip
        entree = Entree(*champs, calculer(*champs))
        conn.execute(
            "INSERT INTO registre.entree_journal VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (*champs[:7], Jsonb(details), precedente, entree.empreinte),
        )
    return entree


def parcourir(conn: psycopg.Connection) -> Iterator[Entree]:
    with conn.transaction(), conn.cursor("journal", row_factory=class_row(Entree)) as curseur:
        yield from curseur.execute("SELECT * FROM registre.entree_journal ORDER BY sequence")


def verifier(conn: psycopg.Connection) -> list[Anomalie]:
    anomalies, attendue, precedente = [], 1, ORIGINE
    for e in parcourir(conn):
        if e.sequence != attendue:
            anomalies.append(
                Anomalie("journal_trou", f"Entrées {attendue} à {e.sequence - 1} absentes.")
            )
        elif e.empreinte_precedente != precedente:
            anomalies.append(Anomalie("journal_rupture", f"Chaîne rompue à l'entrée {e.sequence}."))
        recalculee = calculer(
            e.sequence, e.affaire_id, e.preuve_id, e.acteur, e.action, e.motif, e.date_utc,
            e.details, e.empreinte_precedente,
        )  # fmt: skip
        if recalculee != e.empreinte:
            anomalies.append(Anomalie("journal_altere", f"Entrée {e.sequence} modifiée."))
        attendue, precedente = e.sequence + 1, e.empreinte
    return anomalies
