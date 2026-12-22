import io
import os
from datetime import UTC, date, datetime

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from forensicx_registre import base, cles
from forensicx_registre.coffre import CoffreFichiers
from forensicx_registre.registre import Reception, Registre

RECEPTION = {
    "nom": "poste-01.raw",
    "nature": "mémoire",
    "remettant": "Awa Test",
    "lieu": "Dakar",
    "recue_le": datetime(2026, 12, 1, 9, 30, tzinfo=UTC),
    "methode": "copie de test",
    "motif": "exercice",
    "autorisation": "TEST-001",
    "conserver_jusqu_au": date(2027, 12, 1),
}


@pytest.fixture
def dsn():
    """Base neuve par test. FORENSICX_TEST_BASE désigne un serveur où créer des bases."""
    serveur = os.environ["FORENSICX_TEST_BASE"]
    nom = f"fx_test_{os.getpid()}_{os.urandom(4).hex()}"
    with psycopg.connect(serveur, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(nom)))
        yield make_conninfo(serveur, dbname=nom)
        admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(nom)))


@pytest.fixture
def admin(dsn):
    with psycopg.connect(dsn, autocommit=True) as conn:
        base.initialiser(conn)
        yield conn


@pytest.fixture
def conn(admin, dsn):
    """Connexion avec les droits limités de l'application."""
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("SET ROLE registre_application")
        yield conn


@pytest.fixture
def dossier_cles(tmp_path):
    dossier = tmp_path / "cles"
    dossier.mkdir()
    cles.creer_cle_coffre(dossier / "coffre.cle")
    cles.creer_cle_scelle(dossier / "scelle.cle", dossier / "scelle.pub")
    return dossier


@pytest.fixture
def racine(tmp_path):
    racine = tmp_path / "coffre"
    racine.mkdir()
    return racine


@pytest.fixture
def coffre(racine, dossier_cles):
    return CoffreFichiers(racine, cles.lire_cle_coffre(dossier_cles / "coffre.cle"))


@pytest.fixture
def registre(conn, coffre):
    return Registre(conn, coffre)


@pytest.fixture
def affaire(registre):
    return registre.ouvrir_affaire(
        reference="TEST-2026-01", intitule="Exercice", responsable="R. Test", acteur="gardien"
    )


@pytest.fixture
def deposer(registre, affaire):
    def _deposer(contenu=b"contenu de test", **options):
        champs = RECEPTION | options.pop("reception", {})
        return registre.deposer(
            affaire, io.BytesIO(contenu), Reception(**champs), acteur="gardien", **options
        )

    return _deposer


@pytest.fixture
def scelles_externes(tmp_path):
    dossier = tmp_path / "support-externe"
    dossier.mkdir()
    return dossier


def codes(anomalies):
    return {a.code for a in anomalies}


def modifier(admin, requete):
    """Simule un administrateur de la base qui désactive la protection."""
    admin.execute("ALTER TABLE registre.entree_journal DISABLE TRIGGER ajout_seul")
    admin.execute(requete)
    admin.execute("ALTER TABLE registre.entree_journal ENABLE TRIGGER ajout_seul")
