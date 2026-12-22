"""Personnes connues et droits par affaire. Chaque changement est inscrit au journal."""

from datetime import UTC, datetime
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

from . import journal
from .erreurs import ErreurRegistre


def connaitre(conn: psycopg.Connection, sujet: str, identifiant: str, nom: str) -> None:
    conn.execute(
        "INSERT INTO registre.utilisateur AS u VALUES (%s,%s,%s) ON CONFLICT (sujet) DO UPDATE"
        " SET identifiant = excluded.identifiant, nom = excluded.nom"
        " WHERE (u.identifiant, u.nom) <> (excluded.identifiant, excluded.nom)",
        (sujet, identifiant, nom),
    )


def lister_utilisateurs(conn: psycopg.Connection) -> list[dict]:
    with conn.cursor(row_factory=dict_row) as curseur:
        return curseur.execute(
            "SELECT sujet, identifiant, nom FROM registre.utilisateur ORDER BY identifiant"
        ).fetchall()


def lister(conn: psycopg.Connection, affaire_id: UUID) -> list[dict]:
    with conn.cursor(row_factory=dict_row) as curseur:
        return curseur.execute(
            "SELECT u.sujet, u.identifiant, u.nom, m.ajoute_le FROM registre.affaire_membre m"
            " JOIN registre.utilisateur u USING (sujet) WHERE m.affaire_id = %s"
            " ORDER BY u.identifiant",
            (affaire_id,),
        ).fetchall()


def est_membre(conn: psycopg.Connection, affaire_id: UUID, sujet: str) -> bool:
    return bool(
        conn.execute(
            "SELECT 1 FROM registre.affaire_membre WHERE affaire_id = %s AND sujet = %s",
            (affaire_id, sujet),
        ).fetchone()
    )


def _designer(conn: psycopg.Connection, sujet: str) -> dict:
    """Le nom est figé dans le journal : la table des personnes, elle, peut changer."""
    ligne = conn.execute(
        "SELECT identifiant, nom FROM registre.utilisateur WHERE sujet = %s", (sujet,)
    ).fetchone()
    identifiant, nom = ligne or (None, None)
    return {"sujet": sujet, "identifiant": identifiant, "nom": nom}


def ajouter(conn: psycopg.Connection, affaire_id: UUID, sujet: str, *, acteur: str) -> None:
    try:
        with conn.transaction():
            conn.execute(
                "INSERT INTO registre.affaire_membre VALUES (%s,%s,%s)",
                (affaire_id, sujet, datetime.now(UTC)),
            )
            journal.ajouter(
                conn, acteur=acteur, action="membre_ajoute", motif="Droit d'accès à l'affaire",
                affaire_id=affaire_id, details=_designer(conn, sujet),
            )  # fmt: skip
    except psycopg.errors.UniqueViolation:
        raise ErreurRegistre("Cette personne est déjà membre de l'affaire.") from None
    except psycopg.errors.ForeignKeyViolation:
        raise ErreurRegistre("Personne inconnue : elle doit d'abord se connecter.") from None


def retirer(conn: psycopg.Connection, affaire_id: UUID, sujet: str, *, acteur: str) -> None:
    with conn.transaction():
        retire = conn.execute(
            "DELETE FROM registre.affaire_membre WHERE affaire_id = %s AND sujet = %s",
            (affaire_id, sujet),
        ).rowcount
        if not retire:
            raise ErreurRegistre("Cette personne n'est pas membre de l'affaire.")
        journal.ajouter(
            conn, acteur=acteur, action="membre_retire", motif="Retrait du droit d'accès",
            affaire_id=affaire_id, details=_designer(conn, sujet),
        )  # fmt: skip
