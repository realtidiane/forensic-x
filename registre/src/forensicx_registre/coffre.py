"""Coffre : garde les originaux chiffrés et ne lance aucune analyse.

Format d'un original : en-tête, puis blocs AES-256-GCM. Le nonce d'un bloc contient son
numéro et un indicateur de fin : un bloc déplacé, retiré ou ajouté fait échouer la lecture.
"""

import hashlib
import os
import shutil
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .erreurs import ErreurIntegrite, ErreurRegistre

MAGIQUE = b"FXC1"
BLOC = 1024 * 1024
ETIQUETTE = 16
TAILLE_CLE_CHIFFREE = 32 + ETIQUETTE
TAILLE_NONCE = 12
TAILLE_PREFIXE = 7
TAILLE_ENTETE = len(MAGIQUE) + TAILLE_NONCE + TAILLE_CLE_CHIFFREE + TAILLE_PREFIXE


@dataclass(frozen=True)
class Empreinte:
    sha256: str
    taille: int


class Coffre(Protocol):
    dossier: Path

    def preparer(self, identifiant: UUID, source: BinaryIO, taille: int | None) -> Empreinte:
        """Écrit un original en attente et renvoie l'empreinte des octets lus."""

    def confirmer(self, identifiant: UUID) -> str:
        """Place l'original dans le coffre et renvoie son emplacement."""

    def abandonner(self, identifiant: UUID) -> None:
        """Retire un original en attente, jamais un original confirmé."""

    def lire(self, identifiant: UUID) -> Iterator[bytes]:
        """Déchiffre un original confirmé."""

    def identifiants(self) -> set[UUID]:
        """Liste les originaux confirmés."""


def lire_par_blocs(source: BinaryIO, taille: int) -> Iterator[bytes]:
    """Renvoie des blocs pleins, même si la source fait des lectures partielles."""
    tampon = bytearray()
    while morceau := source.read(taille - len(tampon)):
        tampon += morceau
        if len(tampon) == taille:
            yield bytes(tampon)
            tampon.clear()
    if tampon:
        yield bytes(tampon)


def _avec_fin(blocs: Iterator[bytes]) -> Iterator[tuple[bytes, bool]]:
    precedent = next(blocs, b"")
    for bloc in blocs:
        yield precedent, False
        precedent = bloc
    yield precedent, True


def _nonce(prefixe: bytes, numero: int, dernier: bool) -> bytes:
    return prefixe + numero.to_bytes(4, "big") + bytes([dernier])


def _synchroniser_dossier(dossier: Path) -> None:
    fd = os.open(dossier, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class CoffreFichiers:
    def __init__(self, racine: Path, cle: bytes):
        if not racine.is_dir():
            raise ErreurRegistre(f"Coffre introuvable : {racine}. Le support est-il branché ?")
        self.dossier = racine
        self._originaux = racine / "originaux"
        self._attente = racine / "en-attente"
        self._cle = AESGCM(cle)
        for dossier in (self._originaux, self._attente):
            dossier.mkdir(mode=0o700, exist_ok=True)

    def _original(self, identifiant: UUID) -> Path:
        return self._originaux / f"{identifiant}.fxc"

    def _en_attente(self, identifiant: UUID) -> Path:
        return self._attente / f"{identifiant}.partiel"

    def preparer(self, identifiant: UUID, source: BinaryIO, taille: int | None) -> Empreinte:
        if taille is not None:
            blocs = taille // BLOC + 1
            if shutil.disk_usage(self._attente).free < taille + blocs * ETIQUETTE + TAILLE_ENTETE:
                raise ErreurRegistre("Espace insuffisant dans le coffre pour cette preuve.")
        chemin = self._en_attente(identifiant)
        try:
            ecrite = self._chiffrer(chemin, identifiant, source)
            relue = self._empreinte(self._dechiffrer(chemin, identifiant))
            if relue != ecrite:
                raise ErreurIntegrite("La relecture du coffre ne correspond pas au dépôt.")
        except BaseException:
            chemin.unlink(missing_ok=True)
            raise
        return ecrite

    def confirmer(self, identifiant: UUID) -> str:
        original = self._original(identifiant)
        attente = self._en_attente(identifiant)
        attente.chmod(0o400)
        # Un lien échoue si la cible existe : un original n'est jamais écrasé.
        os.link(attente, original)
        attente.unlink()
        _synchroniser_dossier(self._originaux)
        return original.name

    def abandonner(self, identifiant: UUID) -> None:
        self._en_attente(identifiant).unlink(missing_ok=True)

    def lire(self, identifiant: UUID) -> Iterator[bytes]:
        return self._dechiffrer(self._original(identifiant), identifiant)

    def identifiants(self) -> set[UUID]:
        return {UUID(p.stem) for p in self._originaux.glob("*.fxc")}

    @staticmethod
    def _empreinte(blocs: Iterator[bytes]) -> Empreinte:
        calcul, taille = hashlib.sha256(), 0
        for bloc in blocs:
            calcul.update(bloc)
            taille += len(bloc)
        return Empreinte(calcul.hexdigest(), taille)

    def _chiffrer(self, chemin: Path, identifiant: UUID, source: BinaryIO) -> Empreinte:
        cle, nonce_cle, prefixe = os.urandom(32), os.urandom(TAILLE_NONCE), os.urandom(7)
        contexte = MAGIQUE + identifiant.bytes
        chiffre = AESGCM(cle)
        calcul, taille = hashlib.sha256(), 0
        fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as sortie:
            sortie.write(MAGIQUE + nonce_cle)
            sortie.write(self._cle.encrypt(nonce_cle, cle, contexte) + prefixe)
            for numero, (bloc, dernier) in enumerate(_avec_fin(lire_par_blocs(source, BLOC))):
                calcul.update(bloc)
                taille += len(bloc)
                sortie.write(chiffre.encrypt(_nonce(prefixe, numero, dernier), bloc, contexte))
            sortie.flush()
            os.fsync(sortie.fileno())
        return Empreinte(calcul.hexdigest(), taille)

    def _dechiffrer(self, chemin: Path, identifiant: UUID) -> Iterator[bytes]:
        contexte = MAGIQUE + identifiant.bytes
        try:
            with chemin.open("rb") as f:
                entete = f.read(TAILLE_ENTETE)
                if len(entete) != TAILLE_ENTETE or not entete.startswith(MAGIQUE):
                    raise ErreurIntegrite(f"En-tête invalide pour l'original {identifiant}.")
                debut = len(MAGIQUE)
                nonce_cle = entete[debut : debut + TAILLE_NONCE]
                cle_chiffree = entete[debut + TAILLE_NONCE : -TAILLE_PREFIXE]
                prefixe = entete[-TAILLE_PREFIXE:]
                chiffre = AESGCM(self._cle.decrypt(nonce_cle, cle_chiffree, contexte))
                blocs = _avec_fin(lire_par_blocs(f, BLOC + ETIQUETTE))
                for numero, (bloc, dernier) in enumerate(blocs):
                    yield chiffre.decrypt(_nonce(prefixe, numero, dernier), bloc, contexte)
        except FileNotFoundError:
            raise ErreurIntegrite(f"L'original {identifiant} est absent du coffre.") from None
        except (InvalidTag, ValueError):
            raise ErreurIntegrite(
                f"L'original {identifiant} est altéré, ou la clé du coffre est incorrecte."
            ) from None
