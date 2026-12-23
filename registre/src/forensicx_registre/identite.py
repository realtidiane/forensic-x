"""Vérifie les jetons Keycloak. Le registre ne fait confiance à aucun autre service."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

import jwt

AUDIENCE = "forensicx-registre"


class Role(StrEnum):
    GARDIEN = "gardien"
    ANALYSTE = "analyste"
    RESPONSABLE = "responsable"
    AUDITEUR = "auditeur"
    ADMINISTRATEUR = "administrateur"


class JetonInvalide(Exception):
    pass


@dataclass(frozen=True)
class Personne:
    sujet: str
    identifiant: str
    nom: str
    roles: frozenset[Role]

    @property
    def acteur(self) -> str:
        """Texte inscrit au journal, avec tous les rôles pour rendre un cumul visible."""
        return f"{self.identifiant} ({self.sujet}) ; rôles : {', '.join(sorted(self.roles))}"


class Verificateur:
    def __init__(self, emetteur: str, trouver_cle: Callable[[str], object]):
        self._emetteur = emetteur
        self._trouver_cle = trouver_cle

    @classmethod
    def depuis_keycloak(cls, emetteur: str, url_cles: str) -> "Verificateur":
        client = jwt.PyJWKClient(url_cles, timeout=5)
        return cls(emetteur, lambda jeton: client.get_signing_key_from_jwt(jeton).key)

    def lire(self, jeton: str) -> Personne:
        try:
            contenu = jwt.decode(
                jeton,
                self._trouver_cle(jeton),
                algorithms=["RS256"],
                audience=AUDIENCE,
                issuer=self._emetteur,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
            )
            if contenu.get("typ") != "Bearer":
                raise JetonInvalide("Ce n'est pas un jeton d'accès.")
            identifiant = contenu["preferred_username"]
            roles = contenu.get("realm_access", {}).get("roles", [])
        except (jwt.PyJWTError, KeyError, AttributeError) as e:
            raise JetonInvalide(str(e)) from e
        roles = frozenset(r for r in Role if r in roles)
        # Qui gère les comptes n'ouvre aucune affaire, même si un autre rôle lui a été donné.
        if Role.ADMINISTRATEUR in roles:
            roles = frozenset({Role.ADMINISTRATEUR})
        return Personne(
            sujet=contenu["sub"],
            identifiant=identifiant,
            nom=contenu.get("name") or identifiant,
            roles=roles,
        )
