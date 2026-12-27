"""Gestion des comptes vue du registre : des entrées du journal et des nombres, rien d'autre."""

import os
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, get_args

import psycopg
from psycopg.rows import dict_row

from . import journal

Action = Literal[
    "compte_cree", "compte_modifie", "compte_desactive", "compte_reactive", "compte_reinitialise",
    "compte_deverrouille", "sessions_fermees", "appareils_retires", "appareils_oublies",
    "fiche_modifiee", "telephone_remplace", "administration_echouee",
]  # fmt: skip
# Ce qu'une personne fait sur son propre compte, et sur lui seul.
PERSONNELLES = ["appareils_oublies", "fiche_modifiee", "telephone_remplace"]
ACTIONS = list(get_args(Action))
PAR_PAGE = 100
DUREE_AVIS = timedelta(days=30)
JOURS = 14
COLONNES = "sequence, acteur, action, motif, date_utc, details"


def inscrire(
    conn: psycopg.Connection, *, acteur: str, action: str, motif: str, identifiant: str,
    sujet: str | None, details: dict[str, str | None],
) -> None:  # fmt: skip
    journal.ajouter(
        conn, acteur=acteur, action=action, motif=motif,
        details=details | {"identifiant": identifiant, "sujet": sujet},
    )  # fmt: skip


def lister(
    conn: psycopg.Connection, *, avant: int | None = None, identifiant: str | None = None
) -> list[dict]:
    with conn.cursor(row_factory=dict_row) as curseur:
        return curseur.execute(
            f"SELECT {COLONNES} FROM registre.entree_journal WHERE action = ANY(%(actions)s)"  # noqa: S608
            " AND (%(avant)s::bigint IS NULL OR sequence < %(avant)s)"
            " AND (%(identifiant)s::text IS NULL OR details->>'identifiant' = %(identifiant)s)"
            " ORDER BY sequence DESC LIMIT %(limite)s",
            {"actions": ACTIONS, "avant": avant, "identifiant": identifiant, "limite": PAR_PAGE},
        ).fetchall()


def avis(conn: psycopg.Connection, sujet: str, identifiant: str, *, auditeurs: bool) -> list[dict]:
    """Une réinitialisation permettrait d'entrer à la place de quelqu'un : la personne le voit."""
    with conn.cursor(row_factory=dict_row) as curseur:
        return curseur.execute(
            f"SELECT {COLONNES} FROM registre.entree_journal WHERE action = ANY(%(actions)s)"  # noqa: S608
            " AND date_utc > %(depuis)s"
            " AND action <> ALL(%(personnelles)s)"
            " AND coalesce(details->>'action', '') <> ALL(%(personnelles)s)"
            " AND (details->>'sujet' = %(sujet)s"
            " OR details->>'sujet' IS NULL AND details->>'identifiant' = %(identifiant)s"
            " OR %(auditeurs)s AND action <> 'administration_echouee'"
            " AND 'auditeur' = ANY(string_to_array(details->>'roles', ', '))"
            " AND NOT 'auditeur'"
            " = ANY(string_to_array(coalesce(details->>'roles_avant', ''), ', ')))"
            " ORDER BY sequence DESC LIMIT 20",
            {
                "actions": ACTIONS, "depuis": datetime.now(UTC) - DUREE_AVIS, "sujet": sujet,
                "identifiant": identifiant, "auditeurs": auditeurs, "personnelles": PERSONNELLES,
            },
        ).fetchall()  # fmt: skip


def disque(nom: str, dossier: Path) -> dict:
    """`disque` reconnaît deux dossiers rangés au même endroit."""
    try:
        espace = shutil.disk_usage(dossier)
        return {
            "nom": nom, "disque": os.stat(dossier).st_dev, "total": espace.total,
            "libre": espace.free,
        }  # fmt: skip
    except OSError:
        return {"nom": nom, "disque": None, "total": None, "libre": None}


def etat(conn: psycopg.Connection) -> dict:
    with conn.cursor(row_factory=dict_row) as curseur:
        nombres = curseur.execute(
            "SELECT (SELECT count(*) FROM registre.affaire WHERE statut = 'ouverte') AS ouvertes,"
            " (SELECT count(*) FROM registre.affaire WHERE statut = 'cloturee') AS cloturees,"
            " (SELECT count(*) FROM registre.preuve) AS preuves,"
            " (SELECT coalesce(sum(taille), 0)::bigint FROM registre.preuve) AS octets,"
            " (SELECT count(*) FROM registre.copie_travail WHERE detruite_le IS NULL) AS copies,"
            " (SELECT count(*) FROM registre.entree_journal) AS entrees,"
            " (SELECT max(cree_le) FROM registre.scelle_journal) AS dernier_scelle"
        ).fetchone()
        activite = curseur.execute(
            "SELECT to_char(j, 'YYYY-MM-DD') AS jour, count(e.sequence) AS nombre"
            " FROM generate_series((now() AT TIME ZONE 'UTC')::date - %s,"
            " (now() AT TIME ZONE 'UTC')::date, interval '1 day') j"
            " LEFT JOIN registre.entree_journal e"
            " ON e.date_utc >= j AT TIME ZONE 'UTC'"
            " AND e.date_utc < (j + interval '1 day') AT TIME ZONE 'UTC'"
            " GROUP BY j ORDER BY j",
            (JOURS - 1,),
        ).fetchall()
        affaires = curseur.execute(
            "SELECT m.sujet, count(*) AS nombre FROM registre.affaire_membre m"
            " JOIN registre.affaire a ON a.id = m.affaire_id WHERE a.statut = 'ouverte'"
            " GROUP BY m.sujet"
        ).fetchall()
    return nombres | {
        "activite": activite,
        "affaires_par_compte": {ligne["sujet"]: ligne["nombre"] for ligne in affaires},
    }
