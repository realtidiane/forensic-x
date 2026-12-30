"""Lit les résultats d'un moteur.

Un moteur a pu être détourné par une preuve piégée : ses fichiers peuvent être des liens vers un
secret, être énormes ou contenir n'importe quoi. Rien n'est suivi ni accepté sans contrôle.
"""

import hashlib
import json
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, BinaryIO, Literal

from pydantic import AwareDatetime, BaseModel, Field, StringConstraints, ValidationError

TAILLE_MAX = 64 * 1024 * 1024
CONSTATS_MAX = 1_000_000
CONSTATS_TAILLE_MAX = 8 * 1024**3
LIGNE_MAX = 1024 * 1024

Court = Annotated[str, StringConstraints(max_length=500)]
Valeur = Annotated[str, StringConstraints(max_length=40_000)] | int | float | bool | None


TypeConstat = Literal[
    "processus", "connexion", "systeme", "alerte", "evenement",
    "echange_web", "nom_demande", "session_tls", "certificat", "fichier", "echange", "flux",
    "partition", "fichier_disque", "modification_fichier", "machine", "adresse_externe",
    "zone_executable", "journal_windows", "changement_fichier",
    "tache_planifiee", "visite_web", "telechargement_web",
    "execution_programme", "demarrage_automatique", "service_windows", "compte_windows",
    "peripherique_usb", "saisie_windows", "reglage_windows",
    "requete_web", "visiteur_web", "journal_web",
    "programme_examine", "regle_yara", "capacite", "texte_programme",
    "fichier_extrait",
    "document_extrait", "programme_installe", "fichier_ouvert",
    "courriel", "document", "message", "appel", "contact", "fichier_en_ligne", "corbeille",
    "fichier_indexe",
]  # fmt: skip


class ResultatInvalide(Exception):
    pass


class Etat(BaseModel):
    etat: Literal["en_cours", "terminee", "partielle", "echouee", "annulee"]
    message: Annotated[str, StringConstraints(max_length=2000)] = ""


class Manifeste(BaseModel):
    version: Court
    sha256_entree: Court
    sha256_sorties: dict[Court, Court]


class Source(BaseModel):
    fichier: Court
    ligne: int


class Constat(BaseModel):
    type: TypeConstat
    date: AwareDatetime | None
    type_date: Court | None
    sources: Annotated[list[Source], Field(min_length=1, max_length=100)]
    donnees: Annotated[dict[Court, Valeur], Field(max_length=100)]


def ouvrir(racine: Path, *chemin: str) -> BinaryIO | None:
    """Ouvre un vrai fichier, sans suivre aucun lien. None s'il n'existe pas."""
    dossier = os.open(racine, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for partie in chemin[:-1]:
            suivant = os.open(partie, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dossier)
            os.close(dossier)
            dossier = suivant
        # O_NONBLOCK : un tube nommé bloquerait le service pour toujours.
        fd = os.open(chemin[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dossier)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise ResultatInvalide(f"{chemin[-1]} n'est pas un fichier ordinaire.") from e
    finally:
        os.close(dossier)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ResultatInvalide(f"{chemin[-1]} n'est pas un fichier ordinaire.")
    return os.fdopen(fd, "rb")


def lire_fichier(racine: Path, *chemin: str) -> bytes | None:
    fichier = ouvrir(racine, *chemin)
    if fichier is None:
        return None
    with fichier as f:
        contenu = f.read(TAILLE_MAX + 1)
    if len(contenu) > TAILLE_MAX:
        raise ResultatInvalide(f"{chemin[-1]} est trop gros.")
    return contenu


def _refuser_constante(nom: str) -> None:
    raise ValueError(f"{nom} n'est pas une valeur JSON.")


def _nettoyer(valeur: object) -> object:
    """PostgreSQL refuse le caractère nul et l'Unicode incomplet. Les sorties brutes les gardent."""
    if isinstance(valeur, str):
        return valeur.replace("\0", "\ufffd").encode("utf-8", "replace").decode()
    if isinstance(valeur, dict):
        return {_nettoyer(k): _nettoyer(v) for k, v in valeur.items()}
    if isinstance(valeur, list):
        return [_nettoyer(v) for v in valeur]
    return valeur


def lire[M: BaseModel](modele: type[M], contenu: bytes) -> M:
    try:
        return modele.model_validate(
            _nettoyer(json.loads(contenu, parse_constant=_refuser_constante))
        )
    except (ValueError, ValidationError, RecursionError) as e:
        raise ResultatInvalide(f"{modele.__name__} illisible.") from e


def lire_etat(racine: Path, analyse: str) -> Etat | None:
    contenu = lire_fichier(racine, analyse, "etat.json")
    return None if contenu is None else lire(Etat, contenu)


def lire_manifeste(racine: Path, analyse: str) -> tuple[Manifeste, str] | None:
    contenu = lire_fichier(racine, analyse, "manifeste.json")
    if contenu is None:
        return None
    return lire(Manifeste, contenu), hashlib.sha256(contenu).hexdigest()


def lire_constats(racine: Path, analyse: str, manifeste: Manifeste) -> Iterator[Constat]:
    """Lit au fil de l'eau. L'empreinte n'est connue qu'à la fin : l'appelant annule tout si elle
    est fausse."""
    fichier = ouvrir(racine, analyse, "constats.jsonl")
    if fichier is None:
        raise ResultatInvalide("Les constats sont absents.")
    empreinte, taille, nombre = hashlib.sha256(), 0, 0
    with fichier as f:
        while ligne := f.readline(LIGNE_MAX + 1):
            empreinte.update(ligne)
            taille, nombre = taille + len(ligne), nombre + 1
            if len(ligne) > LIGNE_MAX or taille > CONSTATS_TAILLE_MAX or nombre > CONSTATS_MAX:
                raise ResultatInvalide("Le moteur a produit trop de constats.")
            yield lire(Constat, ligne)
    if empreinte.hexdigest() != manifeste.sha256_sorties.get("constats.jsonl"):
        raise ResultatInvalide("Les constats diffèrent de l'empreinte du manifeste.")
