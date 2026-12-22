from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from conftest import codes

from forensicx_registre import cles, journal, scelles
from forensicx_registre.erreurs import ErreurIntegrite, ErreurRegistre


def ecrire(conn, nombre=3):
    for i in range(nombre):
        journal.ajouter(conn, acteur="é'\"\\", action="test", motif=f"n° {i}", details={"i": i})


def modifier(admin, requete):
    """Simule un administrateur de la base qui désactive la protection."""
    admin.execute("ALTER TABLE registre.entree_journal DISABLE TRIGGER ajout_seul")
    admin.execute(requete)
    admin.execute("ALTER TABLE registre.entree_journal ENABLE TRIGGER ajout_seul")


@pytest.fixture
def cle(dossier_cles):
    return cles.lire_cle_scelle(dossier_cles / "scelle.cle")


def test_journal_intact(conn):
    ecrire(conn)
    assert journal.verifier(conn) == []


@pytest.mark.parametrize(
    "requete",
    [
        "UPDATE registre.entree_journal SET motif = 'x'",
        "DELETE FROM registre.entree_journal",
        "TRUNCATE registre.entree_journal",
        "UPDATE registre.preuve SET sha256 = ''",
        "DELETE FROM registre.preuve",
    ],
)
def test_ajout_seul(conn, admin, requete):
    ecrire(conn)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(requete)
    with pytest.raises(psycopg.errors.RaiseException, match="accepte seulement"):
        admin.execute(requete)


@pytest.mark.parametrize(
    ("requete", "code"),
    [
        ("UPDATE registre.entree_journal SET motif = 'x' WHERE sequence = 2", "journal_altere"),
        ("UPDATE registre.entree_journal SET details = '{}' WHERE sequence = 2", "journal_altere"),
        ("DELETE FROM registre.entree_journal WHERE sequence = 2", "journal_trou"),
        ("DELETE FROM registre.entree_journal WHERE sequence = 1", "journal_trou"),
    ],
)
def test_alteration_detectee(conn, admin, requete, code):
    ecrire(conn)
    modifier(admin, requete)
    assert code in codes(journal.verifier(conn))


def test_ecritures_simultanees(admin, dsn):
    def travail(_):
        with psycopg.connect(dsn, autocommit=True) as c:
            ecrire(c, 10)

    with ThreadPoolExecutor(8) as groupe:
        list(groupe.map(travail, range(8)))
    assert journal.verifier(admin) == []
    assert admin.execute("SELECT max(sequence) FROM registre.entree_journal").fetchone() == (80,)


def test_acteur_obligatoire(conn):
    with pytest.raises(ErreurRegistre):
        journal.ajouter(conn, acteur=" ", action="test", motif="")


def test_scelle_valide_apres_nouvelles_entrees(conn, cle, scelles_externes):
    ecrire(conn)
    scelles.sceller(conn, scelles_externes, cle)
    ecrire(conn)
    scelles.sceller(conn, scelles_externes, cle)
    assert scelles.verifier(conn, scelles_externes, cle.public_key()) == []


def test_fin_du_journal_supprimee(conn, admin, cle, scelles_externes):
    ecrire(conn)
    scelles.sceller(conn, scelles_externes, cle)
    modifier(admin, "DELETE FROM registre.entree_journal WHERE sequence = 3")
    assert journal.verifier(conn) == []  # la chaîne seule ne voit rien
    assert codes(scelles.verifier(conn, scelles_externes, cle.public_key())) == {"journal_recul"}
    ecrire(conn, 1)  # une nouvelle entrée 3 ne masque pas la suppression
    assert codes(scelles.verifier(conn, scelles_externes, cle.public_key())) == {"journal_reecrit"}
    with pytest.raises(ErreurIntegrite):
        scelles.sceller(conn, scelles_externes, cle)


def test_scelle_falsifie(conn, cle, scelles_externes):
    ecrire(conn)
    fichier = scelles.sceller(conn, scelles_externes, cle)
    fichier.write_text(fichier.read_text().replace('"sequence": 3', '"sequence": 2'))
    assert codes(scelles.verifier(conn, scelles_externes, cle.public_key())) == {"scelle_invalide"}


@pytest.mark.parametrize("contenu", ["", "[]", "{}", '{"sequence": 1}'])
def test_scelle_illisible(conn, cle, scelles_externes, contenu):
    ecrire(conn)
    (scelles_externes / "scelle-x.json").write_text(contenu)
    assert codes(scelles.verifier(conn, scelles_externes, cle.public_key())) == {"scelle_invalide"}


def test_scelles_absents_signales(conn, cle, scelles_externes):
    ecrire(conn)
    for dossier in (scelles_externes, scelles_externes / "debranche"):
        assert codes(scelles.verifier(conn, dossier, cle.public_key())) == {"scelles_absents"}


def test_cle_lisible_par_tous_refusee(dossier_cles):
    (dossier_cles / "coffre.cle").chmod(0o644)
    with pytest.raises(ErreurRegistre, match="chmod 600"):
        cles.lire_cle_coffre(dossier_cles / "coffre.cle")


def test_cle_jamais_remplacee(dossier_cles):
    with pytest.raises(ErreurRegistre, match="jamais remplacée"):
        cles.creer_cle_coffre(dossier_cles / "coffre.cle")
