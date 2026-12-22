"""Lecture et création des clés. Elles restent dans des fichiers, jamais dans la base."""

import os
import stat
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .erreurs import ErreurRegistre

TAILLE_CLE_COFFRE = 32


def _ecrire(chemin: Path, contenu: bytes, mode: int) -> None:
    try:
        fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError:
        raise ErreurRegistre(f"{chemin} existe déjà : une clé n'est jamais remplacée.") from None
    with os.fdopen(fd, "wb") as f:
        f.write(contenu)
        f.flush()
        os.fsync(f.fileno())


def _lire_secret(chemin: Path) -> bytes:
    try:
        droits = stat.S_IMODE(chemin.stat().st_mode)
        if droits & 0o077:
            raise ErreurRegistre(f"{chemin} est lisible par d'autres comptes : chmod 600 requis.")
        return chemin.read_bytes()
    except OSError as e:
        raise ErreurRegistre(f"Clé illisible : {chemin} ({e.strerror})") from e


def creer_cle_coffre(chemin: Path) -> None:
    _ecrire(chemin, os.urandom(TAILLE_CLE_COFFRE), 0o600)


def lire_cle_coffre(chemin: Path) -> bytes:
    cle = _lire_secret(chemin)
    if len(cle) != TAILLE_CLE_COFFRE:
        raise ErreurRegistre(f"{chemin} n'est pas une clé de coffre valide.")
    return cle


def creer_cle_scelle(prive: Path, public: Path) -> None:
    if public.exists():
        raise ErreurRegistre(f"{public} existe déjà : une clé n'est jamais remplacée.")
    cle = Ed25519PrivateKey.generate()
    _ecrire(
        prive,
        cle.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        0o600,
    )
    _ecrire(
        public,
        cle.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        0o644,
    )


def lire_cle_scelle(chemin: Path) -> Ed25519PrivateKey:
    try:
        cle = serialization.load_pem_private_key(_lire_secret(chemin), password=None)
    except ValueError as e:
        raise ErreurRegistre(f"{chemin} n'est pas une clé de scellé valide.") from e
    if not isinstance(cle, Ed25519PrivateKey):
        raise ErreurRegistre(f"{chemin} n'est pas une clé Ed25519.")
    return cle


def lire_cle_publique(chemin: Path) -> Ed25519PublicKey:
    try:
        cle = serialization.load_pem_public_key(chemin.read_bytes())
    except (OSError, ValueError) as e:
        raise ErreurRegistre(f"Clé publique illisible : {chemin}") from e
    if not isinstance(cle, Ed25519PublicKey):
        raise ErreurRegistre(f"{chemin} n'est pas une clé Ed25519.")
    return cle
