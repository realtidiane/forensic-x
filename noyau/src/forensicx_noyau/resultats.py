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
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, Field, StringConstraints, ValidationError

TAILLE_MAX = 128 * 1024 * 1024
CONSTATS_MAX = 200_000

Court = Annotated[str, StringConstraints(max_length=500)]
Valeur = Annotated[str, StringConstraints(max_length=40_000)] | int | float | bool | None


class ResultatInvalide(Exception):
    pass


class Etat(BaseModel):
    etat: Literal["en_cours", "terminee", "partielle", "echouee"]
    message: Annotated[str, StringConstraints(max_length=2000)] = ""


class Manifeste(BaseModel):
    version: Court
    sha256_entree: Court
    sha256_sorties: dict[Court, Court]


class Source(BaseModel):
    fichier: Court
    ligne: int


class Constat(BaseModel):
    type: Literal["processus", "connexion", "systeme", "alerte"]
    date: AwareDatetime | None
    type_date: Court | None
    sources: Annotated[list[Source], Field(min_length=1, max_length=100)]
    donnees: Annotated[dict[Court, Valeur], Field(max_length=100)]


def lire_fichier(racine: Path, *chemin: str) -> bytes | None:
    """Contenu d'un vrai fichier, sans suivre aucun lien. None s'il n'existe pas."""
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
    with os.fdopen(fd, "rb") as f:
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
    contenu = lire_fichier(racine, analyse, "constats.jsonl")
    if contenu is None:
        raise ResultatInvalide("Les constats sont absents.")
    if hashlib.sha256(contenu).hexdigest() != manifeste.sha256_sorties.get("constats.jsonl"):
        raise ResultatInvalide("Les constats diffèrent de l'empreinte du manifeste.")
    for numero, ligne in enumerate(contenu.splitlines()):
        if numero >= CONSTATS_MAX:
            raise ResultatInvalide("Le moteur a produit trop de constats.")
        yield lire(Constat, ligne)
