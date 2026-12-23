"""Clients du registre, seul juge des rôles et seul à écrire au journal, et du noyau."""

import httpx2


class Refus(Exception):
    """Réponse à transmettre telle quelle."""

    def __init__(self, code: int, detail: str):
        super().__init__(detail)
        self.code, self.detail = code, detail


def _appeler(client: httpx2.Client, service: str, methode: str, chemin: str, **options):
    try:
        r = client.request(methode, chemin, **options)
        if r.is_success:
            return r.json()
        detail = r.json()["detail"]
    except httpx2.HTTPError as e:
        raise Refus(503, f"{service} ne répond pas. Réessayez dans un instant.") from e
    except (ValueError, KeyError, TypeError):
        detail = None
    raise Refus(r.status_code, detail if isinstance(detail, str) else "Demande refusée.")


class Registre:
    def __init__(self, client: httpx2.Client, secret: str):
        self._client, self._secret = client, secret

    def _entetes(self, autorisation: str) -> dict[str, str]:
        return {"Authorization": autorisation, "X-Forensicx-Secret": self._secret}

    def moi(self, autorisation: str) -> dict:
        return _appeler(
            self._client, "Le registre", "GET", "/api/moi",
            headers={"Authorization": autorisation},
        )  # fmt: skip

    def inscrire(
        self, autorisation: str, *, action: str, motif: str, identifiant: str,
        sujet: str | None = None, details: dict[str, str | None] | None = None,
    ) -> str | None:  # fmt: skip
        """Renvoie un avertissement si l'entrée est inscrite mais pas scellée."""
        return _appeler(
            self._client, "Le registre", "POST", "/interne/administration/journal",
            headers=self._entetes(autorisation),
            json={"action": action, "motif": motif, "identifiant": identifiant, "sujet": sujet,
                  "details": details or {}},
        )["avertissement"]  # fmt: skip

    def etat(self, autorisation: str) -> dict:
        return _appeler(
            self._client, "Le registre", "GET", "/interne/administration/etat",
            headers=self._entetes(autorisation),
        )  # fmt: skip


class Noyau:
    def __init__(self, client: httpx2.Client, secret: str):
        self._client, self._secret = client, secret

    def etat(self) -> dict:
        return _appeler(
            self._client, "Le noyau", "GET", "/interne/administration/etat",
            headers={"X-Forensicx-Secret": self._secret},
        )  # fmt: skip
