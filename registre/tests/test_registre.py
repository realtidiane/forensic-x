import hashlib
import io
import os
import shutil
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import psycopg
import pytest
from conftest import RECEPTION, codes
from psycopg.conninfo import make_conninfo

from forensicx_registre import cles, scelles
from forensicx_registre.erreurs import ErreurIntegrite, ErreurRegistre
from forensicx_registre.registre import Reception, Registre


def nombre_de_preuves(conn):
    return conn.execute("SELECT count(*) FROM registre.preuve").fetchone()[0]


def test_depot_normal(registre, conn, affaire, deposer):
    contenu = b"octets de test"
    attendu = hashlib.sha256(contenu).hexdigest()
    preuve = deposer(contenu, sha256_attendu=attendu.upper(), taille=len(contenu))
    registre.verifier_preuve(preuve, acteur="gardien")
    assert registre.controler(relire_originaux=True) == []
    assert [e["action"] for e in registre.historique(affaire)] == [
        "affaire_ouverte",
        "preuve_deposee",
        "preuve_verifiee",
    ]


def test_empreinte_differente_ouvre_un_incident(registre, conn, racine, affaire, deposer):
    with pytest.raises(ErreurIntegrite, match="Incident"):
        deposer(sha256_attendu="0" * 64)
    assert nombre_de_preuves(conn) == 0
    assert registre.historique(affaire)[-1]["action"] == "incident_empreinte"
    assert not list((racine / "en-attente").iterdir())
    assert registre.controler() == []


@pytest.mark.parametrize(
    ("contenu", "options"),
    [(b"", {}), (b"abc", {"taille": 10}), (b"abc", {"sha256_attendu": "abc"})],
    ids=["vide", "tronque", "empreinte-mal-formee"],
)
def test_depot_refuse(registre, conn, racine, deposer, contenu, options):
    with pytest.raises(ErreurRegistre):
        deposer(contenu, **options)
    assert nombre_de_preuves(conn) == 0
    assert registre.controler() == []


def test_meme_contenu_refuse_deux_fois(deposer):
    deposer(b"abc")
    with pytest.raises(ErreurRegistre, match="déjà déposé"):
        deposer(b"abc")


@pytest.mark.parametrize(
    "champ",
    [
        {"nom": "../../etc/passwd"},
        {"nom": ".."},
        {"nom": "a\nb"},
        {"nom": "é" * 200},
        {"remettant": " "},
        {"recue_le": datetime(2026, 12, 1)},
        {"recue_le": datetime.now(UTC) + timedelta(days=1)},
    ],
)
def test_reception_invalide(champ):
    with pytest.raises(ErreurRegistre):
        Reception(**(RECEPTION | champ))


def test_affaire_inconnue_ou_cloturee(registre, affaire, deposer):
    with pytest.raises(ErreurRegistre, match="inconnue"):
        registre.deposer(uuid4(), io.BytesIO(b"a"), Reception(**RECEPTION), acteur="gardien")
    registre.cloturer_affaire(affaire, acteur="gardien", motif="fin")
    with pytest.raises(ErreurRegistre, match="clôturée"):
        deposer()


def test_reference_unique(registre, affaire):
    with pytest.raises(ErreurRegistre, match="existe déjà"):
        registre.ouvrir_affaire(
            reference="TEST-2026-01", intitule="x", responsable="x", acteur="gardien"
        )
    with pytest.raises(ErreurRegistre, match="L'affaire TEST-2026-01 existe déjà"):
        registre.ouvrir_affaire(
            reference="Test-2026-01", intitule="x", responsable="x", acteur="gardien"
        )


def test_cycle_d_une_copie(registre, conn, tmp_path, affaire, deposer):
    preuve = deposer(b"abc")
    copie = registre.creer_copie(preuve, tmp_path / "copies", acteur="analyste", motif="analyse")
    fichier = tmp_path / "copies" / str(copie) / RECEPTION["nom"]
    assert fichier.read_bytes() == b"abc"
    assert fichier.stat().st_mode & 0o777 == 0o440
    with pytest.raises(ErreurRegistre, match="à détruire"):
        registre.cloturer_affaire(affaire, acteur="gardien", motif="fin")
    registre.detruire_copie(copie, acteur="analyste", motif="analyse finie")
    assert not fichier.parent.exists()
    with pytest.raises(ErreurRegistre, match="déjà détruite"):
        registre.detruire_copie(copie, acteur="analyste", motif="encore")
    registre.cloturer_affaire(affaire, acteur="gardien", motif="fin")


def test_copie_refusee_faute_de_place(registre, tmp_path, deposer, monkeypatch):
    preuve = deposer(b"abc")
    monkeypatch.setattr("shutil.disk_usage", lambda _: SimpleNamespace(free=2))
    with pytest.raises(ErreurRegistre, match="pas assez de place pour cette copie"):
        registre.creer_copie(preuve, tmp_path / "copies", acteur="analyste", motif="analyse")
    assert not list((tmp_path / "copies").iterdir())


def test_destruction_limitee_aux_copies(registre, admin, racine, tmp_path, deposer):
    """Un emplacement modifié dans la base ne doit pas permettre de détruire un original."""
    preuve = deposer()
    copie = registre.creer_copie(preuve, tmp_path / "copies", acteur="analyste", motif="analyse")
    original = racine / "originaux" / f"{preuve}.fxc"
    admin.execute("UPDATE registre.copie_travail SET emplacement = %s", (str(original),))
    with pytest.raises(ErreurIntegrite, match="modifié"):
        registre.detruire_copie(copie, acteur="analyste", motif="fin")
    assert original.exists()


def test_controle_pendant_des_depots(registre, dsn, coffre, affaire, deposer):
    """Des dépôts simultanés ne produisent pas de fausse anomalie de fiche ou de journal."""
    deposer(b"premier")
    fin = threading.Event()
    erreurs = []

    def ecrire():
        with psycopg.connect(dsn, autocommit=True) as c:
            autre, numero = Registre(c, coffre), 0
            while not fin.is_set():
                numero += 1
                try:
                    autre.deposer(
                        affaire, io.BytesIO(b"n%d" % numero), Reception(**RECEPTION), acteur="g"
                    )
                except Exception as e:
                    erreurs.append(e)
                    return

    fil = threading.Thread(target=ecrire)
    fil.start()
    try:
        trouvees = set().union(*(codes(registre.controler()) for _ in range(40)))
    finally:
        fin.set()
        fil.join()
    assert not erreurs
    # Un dépôt en cours d'inscription est au coffre avant d'être dans la base.
    assert trouvees <= {"original_orphelin"}
    assert registre.controler() == []


def test_original_altere(registre, racine, tmp_path, affaire, deposer):
    preuve = deposer()
    fichier = racine / "originaux" / f"{preuve}.fxc"
    fichier.chmod(0o600)
    donnees = bytearray(fichier.read_bytes())
    donnees[-1] ^= 1
    fichier.write_bytes(donnees)

    assert codes(registre.controler(relire_originaux=True)) == {"original_altere"}
    with pytest.raises(ErreurIntegrite):
        registre.verifier_preuve(preuve, acteur="gardien")
    with pytest.raises(ErreurIntegrite):
        registre.creer_copie(preuve, tmp_path / "copies", acteur="analyste", motif="analyse")
    assert not list((tmp_path / "copies").iterdir())
    actions = [e["action"] for e in registre.historique(affaire)]
    assert actions[-2:] == ["incident_integrite", "incident_integrite"]


def test_original_remplace_par_un_detenteur_de_la_cle(registre, coffre, racine, deposer):
    """Le chiffrement est valide : seule l'empreinte de la fiche révèle le remplacement."""
    preuve = deposer(b"original")
    (racine / "originaux" / f"{preuve}.fxc").unlink()
    coffre.preparer(preuve, io.BytesIO(b"remplacant"), None)
    coffre.confirmer(preuve)
    assert codes(registre.controler(relire_originaux=True)) == {"original_altere"}


def test_original_supprime_ou_ajoute(registre, racine, deposer):
    preuve = deposer()
    fichier = racine / "originaux" / f"{preuve}.fxc"
    fichier.rename(fichier.with_name(f"{uuid4()}.fxc"))
    assert codes(registre.controler()) == {"original_absent", "original_orphelin"}


@pytest.mark.parametrize(
    ("requete", "code"),
    [
        (f"UPDATE registre.preuve SET sha256 = '{'0' * 64}'", "fiche_modifiee"),
        ("UPDATE registre.preuve SET remettant = 'autre'", "fiche_modifiee"),
        ("DELETE FROM registre.preuve", "fiche_absente"),
    ],
)
def test_fiche_changee_par_un_administrateur(registre, admin, deposer, requete, code):
    deposer()
    admin.execute("ALTER TABLE registre.preuve DISABLE TRIGGER ajout_seul")
    admin.execute(requete)
    assert codes(registre.controler()) == {code}


def test_inscription_echouee_apres_le_coffre(registre, admin, affaire, deposer):
    admin.execute("REVOKE INSERT ON registre.preuve FROM registre_application")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        deposer()
    assert codes(registre.controler()) == {"original_orphelin"}
    assert len(registre.historique(affaire)) == 1


def test_restauration_puis_retour_en_arriere(
    registre, conn, dsn, admin, coffre, dossier_cles, scelles_externes, tmp_path, deposer
):
    """Restaurer la dernière sauvegarde est accepté ; restaurer une ancienne est signalé."""
    cle = cles.lire_cle_scelle(dossier_cles / "scelle.cle")
    environnement = {**os.environ, "LC_ALL": "C"}

    def sauvegarder(nom):
        fichier = tmp_path / nom
        subprocess.run(["pg_dump", "-Fc", "-f", fichier, "-d", dsn], check=True, env=environnement)
        return fichier

    def restaurer(fichier):
        cible = "fx_restauration_" + os.urandom(4).hex()
        admin.execute(f"CREATE DATABASE {cible}")
        nouvelle = make_conninfo(dsn, dbname=cible)
        subprocess.run(["pg_restore", "-e", "-d", nouvelle, fichier], check=True, env=environnement)
        try:
            with psycopg.connect(nouvelle, autocommit=True) as c:
                resultat = Registre(c, coffre_restaure).controler(relire_originaux=True)
                return codes(resultat + scelles.verifier(c, scelles_externes, cle.public_key()))
        finally:
            admin.execute(f"DROP DATABASE {cible} WITH (FORCE)")

    deposer(b"premiere")
    scelles.sceller(conn, scelles_externes, cle)
    ancienne = sauvegarder("ancienne.dump")
    deposer(b"seconde")
    scelles.sceller(conn, scelles_externes, cle)
    recente = sauvegarder("recente.dump")

    copie = tmp_path / "coffre-restaure"
    shutil.copytree(Path(coffre._originaux).parent, copie)
    coffre_restaure = type(coffre)(copie, cles.lire_cle_coffre(dossier_cles / "coffre.cle"))

    assert restaurer(recente) == set()
    assert restaurer(ancienne) == {"journal_recul", "original_orphelin"}
