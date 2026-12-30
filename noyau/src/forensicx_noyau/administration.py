"""État des moteurs et de la file, pour l'administrateur. Rien ici ne désigne une affaire."""

import os
import shutil
import time
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

OUTILS = (
    "volatility", "hayabusa", "plaso", "zeek", "suricata", "sleuthkit", "web", "programme",
    "documents", "extraction",
)  # fmt: skip
# Un moteur donne signe de vie toutes les deux secondes, sauf pendant une analyse.
DELAI_VIE = 30


def _recent(analyses: Path, outil: str, signe: str) -> bool:
    """Le moteur est hostile : lstat ne suit aucun lien."""
    try:
        date = (analyses / outil / "resultats" / signe).lstat().st_mtime
    except OSError:
        return False
    return time.time() - date < DELAI_VIE


def vie(analyses: Path, outil: str, occupe: bool) -> str:
    """Un moteur au travail ne donne plus signe de vie : la base dit qu'il est occupé."""
    if occupe:
        return "occupe"
    if _recent(analyses, outil, ".vivant"):
        return "pret"
    # Volatility range ses tables de Windows avant sa première analyse : plusieurs minutes.
    return "prepare" if _recent(analyses, outil, ".prepare") else "muet"


def etat(conn: psycopg.Connection, analyses: Path) -> dict:
    with conn.cursor(row_factory=dict_row) as curseur:
        lignes = curseur.execute(
            "SELECT outil, count(*) FILTER (WHERE etat = 'en_attente') AS en_attente,"
            " count(*) FILTER (WHERE etat = 'en_cours') AS en_cours,"
            " count(*) FILTER (WHERE etat IN ('terminee', 'partielle')) AS terminees,"
            " count(*) FILTER (WHERE etat = 'echouee') AS echouees,"
            " count(*) FILTER (WHERE etat = 'annulee') AS annulees,"
            " min(demandee_le) FILTER (WHERE finie_le IS NULL) AS plus_ancienne,"
            " max(finie_le) AS derniere_fin FROM noyau.analyse GROUP BY outil"
        ).fetchall()
    connus = {ligne.pop("outil"): ligne for ligne in lignes}
    vide = {
        "en_attente": 0, "en_cours": 0, "terminees": 0, "echouees": 0, "annulees": 0,
        "plus_ancienne": None, "derniere_fin": None,
    }  # fmt: skip
    moteurs = []
    for outil in OUTILS:
        nombres = connus.get(outil, vide)
        etat_du_moteur = vie(analyses, outil, nombres["en_cours"] > 0)
        moteurs.append({"outil": outil, "vie": etat_du_moteur} | nombres)
    espace = shutil.disk_usage(analyses)
    return {
        "moteurs": moteurs,
        "disques": [{
            "nom": "Résultats des analyses", "disque": os.stat(analyses).st_dev,
            "total": espace.total, "libre": espace.free,
        }],
    }  # fmt: skip
