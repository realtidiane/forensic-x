"""Ligne de commande du registre. Les chemins et la connexion viennent de l'environnement."""

import argparse
import json
import os
import sys
from datetime import date, datetime
from pathlib import Path
from uuid import UUID

import psycopg

from . import base, cles, scelles
from .coffre import CoffreFichiers
from .erreurs import ErreurRegistre
from .registre import Reception, Registre


def _env(nom: str) -> str:
    try:
        return os.environ[nom]
    except KeyError:
        raise ErreurRegistre(f"Variable d'environnement manquante : {nom}") from None


def _analyseur() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="forensicx-registre", description=__doc__)
    s = p.add_subparsers(dest="commande", required=True)

    c = s.add_parser("creer-cles", help="créer la clé du coffre et celles des scellés")
    c.add_argument("dossier", type=Path)
    s.add_parser("creer-base", help="créer le schéma (compte administrateur de la base)")

    def commande(nom: str, aide: str, *textes: str) -> argparse.ArgumentParser:
        c = s.add_parser(nom, help=aide)
        for texte in ("acteur", *textes):
            c.add_argument(f"--{texte}", required=True)
        return c

    commande("ouvrir-affaire", "ouvrir une affaire", "reference", "intitule", "responsable")
    c = commande("cloturer-affaire", "clôturer une affaire", "motif")
    c.add_argument("affaire", type=UUID)
    c = commande(
        "deposer", "déposer un original", "nature", "remettant", "lieu", "methode", "motif",
        "autorisation",
    )  # fmt: skip
    c.add_argument("affaire", type=UUID)
    c.add_argument("fichier", type=Path)
    c.add_argument("--recue-le", type=datetime.fromisoformat, required=True)
    c.add_argument("--conserver-jusqu-au", type=date.fromisoformat, required=True)
    c.add_argument("--sha256", help="empreinte fournie par le remettant")
    c = commande("verifier", "relire un original et comparer son empreinte")
    c.add_argument("preuve", type=UUID)
    c = commande("copier", "créer une copie de travail vérifiée", "motif")
    c.add_argument("preuve", type=UUID)
    c = commande("detruire-copie", "détruire une copie de travail", "motif")
    c.add_argument("copie", type=UUID)
    s.add_parser("sceller", help="signer la tête du journal sur le support externe")
    c = s.add_parser("controler", help="chercher toute altération")
    c.add_argument("--complet", action="store_true", help="relire aussi tous les originaux")
    c = s.add_parser("exporter", help="exporter l'historique d'une affaire en JSON")
    c.add_argument("affaire", type=UUID)
    return p


def _sceller(conn: psycopg.Connection) -> Path:
    cle = cles.lire_cle_scelle(Path(_env("FORENSICX_CLE_SCELLE")))
    return scelles.sceller(conn, Path(_env("FORENSICX_SCELLES")), cle)


def _deposer(conn: psycopg.Connection, registre: Registre, a: argparse.Namespace) -> None:
    reception = Reception(
        nom=a.fichier.name, nature=a.nature, remettant=a.remettant, lieu=a.lieu,
        recue_le=a.recue_le, methode=a.methode, motif=a.motif, autorisation=a.autorisation,
        conserver_jusqu_au=a.conserver_jusqu_au,
    )  # fmt: skip
    with a.fichier.open("rb") as source:
        taille = os.fstat(source.fileno()).st_size
        print(
            registre.deposer(
                a.affaire, source, reception, acteur=a.acteur, sha256_attendu=a.sha256,
                taille=taille,
            )
        )  # fmt: skip
    try:
        _sceller(conn)
    except (ErreurRegistre, OSError) as e:
        print(f"Preuve déposée, mais PAS scellée : {e}", file=sys.stderr)


def _executer(a: argparse.Namespace) -> int:
    if a.commande == "creer-cles":
        a.dossier.mkdir(mode=0o700, parents=True, exist_ok=True)
        cles.creer_cle_coffre(a.dossier / "coffre.cle")
        cles.creer_cle_scelle(a.dossier / "scelle.cle", a.dossier / "scelle.pub")
        print(f"Clés créées dans {a.dossier}. Gardez-en une copie hors du PC.")
        return 0

    with psycopg.connect(_env("FORENSICX_BASE"), autocommit=True) as conn:
        if a.commande == "creer-base":
            base.initialiser(conn)
            return 0
        if a.commande == "sceller":
            print(_sceller(conn))
            return 0

        cle = cles.lire_cle_coffre(Path(_env("FORENSICX_CLE_COFFRE")))
        registre = Registre(conn, CoffreFichiers(Path(_env("FORENSICX_COFFRE")), cle))
        match a.commande:
            case "ouvrir-affaire":
                print(
                    registre.ouvrir_affaire(
                        reference=a.reference, intitule=a.intitule, responsable=a.responsable,
                        acteur=a.acteur,
                    )
                )  # fmt: skip
            case "cloturer-affaire":
                registre.cloturer_affaire(a.affaire, acteur=a.acteur, motif=a.motif)
            case "deposer":
                _deposer(conn, registre, a)
            case "verifier":
                registre.verifier_preuve(a.preuve, acteur=a.acteur)
                print("Original intact.")
            case "copier":
                dossier = Path(_env("FORENSICX_COPIES"))
                print(registre.creer_copie(a.preuve, dossier, acteur=a.acteur, motif=a.motif))
            case "detruire-copie":
                registre.detruire_copie(a.copie, acteur=a.acteur, motif=a.motif)
            case "exporter":
                json.dump(registre.historique(a.affaire), sys.stdout, indent=2, ensure_ascii=False)
                print()
            case "controler":
                publique = cles.lire_cle_publique(Path(_env("FORENSICX_CLE_SCELLE_PUBLIQUE")))
                anomalies = registre.controler(relire_originaux=a.complet)
                anomalies += scelles.verifier(conn, Path(_env("FORENSICX_SCELLES")), publique)
                for anomalie in anomalies:
                    print(f"[{anomalie.code}] {anomalie.message}")
                if anomalies:
                    return 2
                print("Aucune anomalie.")
    return 0


def principal() -> None:
    a = _analyseur().parse_args()
    try:
        sys.exit(_executer(a))
    except (ErreurRegistre, OSError, psycopg.Error) as e:
        print(f"Erreur : {e}", file=sys.stderr)
        sys.exit(1)
