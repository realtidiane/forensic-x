"""Client du registre, seul juge des accès et seul à écrire dans le journal."""

from typing import BinaryIO
from uuid import UUID

import httpx2

# Le registre relit ce qu'il reçoit avant de répondre.
DELAI_DEPOT = 30 * 60


class Refus(Exception):
    """Réponse du registre à transmettre telle quelle."""

    def __init__(self, code: int, detail: str):
        super().__init__(detail)
        self.code, self.detail = code, detail


class Registre:
    def __init__(self, client: httpx2.Client, secret: str):
        self._client = client
        self._secret = secret

    def _appeler(
        self, methode: str, chemin: str, entetes: dict, corps: dict | None = None, **options
    ):
        try:
            r = self._client.request(methode, chemin, headers=entetes, json=corps, **options)
        except httpx2.HTTPError as e:
            raise Refus(503, "Le registre ne répond pas. Réessayez dans un instant.") from e
        if r.is_success:
            return r.json() if r.content else None
        try:
            detail = r.json()["detail"]
        except (ValueError, KeyError, TypeError):
            detail = None
        raise Refus(r.status_code, detail if isinstance(detail, str) else "Demande refusée.")

    def lire_affaire(self, affaire_id: UUID, autorisation: str) -> tuple[dict, list[dict]]:
        entetes = {"Authorization": autorisation}
        return (
            self._appeler("GET", f"/api/affaires/{affaire_id}", entetes),
            self._appeler("GET", f"/api/affaires/{affaire_id}/historique", entetes),
        )

    def inscrire_export(self, affaire_id: UUID, sha256: str, motif: str, autorisation: str) -> None:
        self._appeler(
            "POST", f"/api/affaires/{affaire_id}/exports", {"Authorization": autorisation},
            {"sha256": sha256, "motif": motif},
        )  # fmt: skip

    def inscrire_avis(self, affaire_id: UUID, avis: dict, autorisation: str) -> None:
        self._appeler(
            "POST", f"/api/affaires/{affaire_id}/liens", {"Authorization": autorisation}, avis
        )

    def ajouter_phrase(self, affaire_id: UUID, phrase: dict, autorisation: str) -> None:
        self._appeler(
            "POST", f"/api/affaires/{affaire_id}/phrases", {"Authorization": autorisation}, phrase
        )

    def inscrire_envoi(self, affaire_id: UUID, envoi: dict, autorisation: str) -> None:
        self._appeler(
            "POST", f"/api/affaires/{affaire_id}/assistant/envois",
            {"Authorization": autorisation}, envoi,
        )  # fmt: skip

    def retirer_phrase(
        self, affaire_id: UUID, phrase_id: UUID, motif: str, autorisation: str
    ) -> None:
        self._appeler(
            "POST", f"/api/affaires/{affaire_id}/phrases/{phrase_id}/retrait",
            {"Authorization": autorisation}, {"motif": motif},
        )  # fmt: skip

    def valider_rapport(self, affaire_id: UUID, sha256: str, motif: str, autorisation: str) -> dict:
        return self._appeler(
            "POST", f"/api/affaires/{affaire_id}/rapports", {"Authorization": autorisation},
            {"sha256": sha256, "motif": motif},
        )  # fmt: skip

    def moi(self, autorisation: str) -> dict:
        return self._appeler("GET", "/api/moi", {"Authorization": autorisation})

    def lister_affaires(self, autorisation: str) -> list[dict]:
        return self._appeler("GET", "/api/affaires", {"Authorization": autorisation})

    def verifier_acces(self, affaire_id: UUID, autorisation: str) -> dict:
        return self._appeler("GET", f"/api/affaires/{affaire_id}", {"Authorization": autorisation})

    def deposer_extrait(
        self, analyse_id: UUID, fichier: BinaryIO, taille: int, autorisation: str, **champs: str
    ) -> dict:
        return self._appeler(
            "PUT", f"/interne/analyses/{analyse_id}/extrait",
            {"Authorization": autorisation, "X-Forensicx-Secret": self._secret,
             "Content-Length": str(taille)},
            params=champs, content=iter(lambda: fichier.read(1024 * 1024), b""),
            timeout=DELAI_DEPOT,
        )  # fmt: skip

    def demander(
        self, copie_id: UUID, analyse_id: UUID, outil: str, motif: str, autorisation: str,
        objet: str | None = None,
    ) -> dict:  # fmt: skip
        corps = {"analyse_id": str(analyse_id), "outil": outil, "motif": motif, "objet": objet}
        return self._appeler(
            "POST", f"/api/copies/{copie_id}/analyses", {"Authorization": autorisation}, corps
        )

    def annuler(self, analyse_id: UUID, motif: str, autorisation: str) -> None:
        self._appeler(
            "POST", f"/api/analyses/{analyse_id}/annulation", {"Authorization": autorisation},
            {"motif": motif},
        )  # fmt: skip

    def conclure(self, analyse_id: UUID, etat: str, version: str, sha256: str | None) -> None:
        corps = {"etat": etat, "version": version, "sha256_manifeste": sha256}
        self._appeler(
            "POST", f"/interne/analyses/{analyse_id}/fin",
            {"X-Forensicx-Secret": self._secret}, corps,
        )  # fmt: skip
