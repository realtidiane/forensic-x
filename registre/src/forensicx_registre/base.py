from importlib.resources import files

import psycopg

from .erreurs import ErreurRegistre


def initialiser(conn: psycopg.Connection) -> None:
    """Crée le schéma. À lancer une fois, avec un compte administrateur de la base."""
    with conn.transaction():
        if conn.execute("SELECT to_regnamespace('registre') IS NOT NULL").fetchone()[0]:
            raise ErreurRegistre("Le schéma « registre » existe déjà : rien n'a été modifié.")
        conn.execute(files(__package__).joinpath("schema.sql").read_text(encoding="utf-8"))
