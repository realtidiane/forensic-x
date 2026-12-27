"""Client de l'API d'administration de Keycloak, avec un compte de service aux droits limités."""

import json
import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import quote

import httpx2

from .plateforme import Refus

CLIENT = "forensicx-administration"
INTERFACE = "forensicx-interface"
ROLES = ("administrateur", "analyste", "auditeur", "gardien", "responsable")
# Écrit par deploiement/comptes/appareil, quand une personne fait confiance à son navigateur.
APPAREIL = "forensicx-appareil"
EVENEMENTS_MAX = 1000
COMPTES_MAX = 1000
journal_technique = logging.getLogger("forensicx.administration")


def _date(millisecondes: int | None) -> str | None:
    if not millisecondes:
        return None
    return datetime.fromtimestamp(millisecondes / 1000, UTC).isoformat(timespec="seconds")


class Comptes:
    def __init__(self, client: httpx2.Client, secret: str):
        self._client, self._secret = client, secret
        self._verrou = threading.Lock()
        self._jeton, self._expire = "", 0.0

    def _acces(self) -> str:
        with self._verrou:
            if time.monotonic() > self._expire:
                r = self._client.post(
                    "/realms/forensicx/protocol/openid-connect/token",
                    data={
                        "grant_type": "client_credentials", "client_id": CLIENT,
                        "client_secret": self._secret,
                    },
                )  # fmt: skip
                if not r.is_success:
                    journal_technique.error("Keycloak refuse le compte de service : %s", r.text)
                    raise Refus(
                        503,
                        "Le service des comptes refuse l'accès. Lancez ./gerer.py"
                        " relier-administration sur le serveur.",
                    )
                contenu = r.json()
                self._jeton = contenu["access_token"]
                self._expire = time.monotonic() + contenu["expires_in"] - 30
            return self._jeton

    def _appeler(self, methode: str, chemin: str, **options) -> httpx2.Response:
        try:
            r = self._client.request(
                methode, f"/admin/realms/forensicx{chemin}",
                headers={"Authorization": f"Bearer {self._acces()}"}, **options,
            )  # fmt: skip
        except httpx2.HTTPError as e:
            raise Refus(503, "Le service des comptes ne répond pas.") from e
        if r.is_success:
            return r
        journal_technique.warning("Keycloak, %s %s : %s %s", methode, chemin, r.status_code, r.text)
        if r.status_code == 404:
            raise Refus(404, "Compte introuvable.")
        if r.status_code == 409:
            raise Refus(409, "Cet identifiant ou ce courriel est déjà utilisé.")
        raise Refus(502, "Le service des comptes a refusé la demande.")

    def _lire(self, chemin: str, **parametres):
        return self._appeler("GET", chemin, params=parametres).json()

    def lister(self) -> list[dict]:
        roles: dict[str, list[str]] = {}
        for role in ROLES:
            for u in self._lire(f"/roles/{role}/users", max=COMPTES_MAX):
                roles.setdefault(u["id"], []).append(role)
        connexions = self.dernieres_connexions()
        return [
            self._fiche(u, roles.get(u["id"], [])) | {"derniere_connexion": connexions.get(u["id"])}
            for u in self._lire("/users", max=COMPTES_MAX)
            if not u["username"].startswith("service-account-")
        ]

    @staticmethod
    def _fiche(u: dict, roles: list[str]) -> dict:
        return {
            "sujet": u["id"], "identifiant": u["username"], "prenom": u.get("firstName") or "",
            "nom": u.get("lastName") or "", "courriel": u.get("email") or "",
            "actif": u["enabled"], "cree_le": _date(u.get("createdTimestamp")), "roles": roles,
        }  # fmt: skip

    def lire(self, sujet: str) -> dict:
        u = self._utilisateur(sujet)
        roles = self._lire(f"/users/{quote(sujet, safe='')}/role-mappings/realm")
        return self._fiche(u, sorted(r["name"] for r in roles if r["name"] in ROLES))

    def _utilisateur(self, sujet: str) -> dict:
        u = self._lire(f"/users/{quote(sujet, safe='')}")
        if u["username"].startswith("service-account-"):
            raise Refus(404, "Compte introuvable.")
        return u

    def detail(self, sujet: str) -> dict:
        moyens = self._lire(f"/users/{sujet}/credentials")
        blocage = self._lire(f"/attack-detection/brute-force/users/{sujet}")
        return {
            "code_enregistre": any(c["type"] == "otp" for c in moyens),
            "telephones": [_telephone(c) for c in _codes(moyens)],
            "mot_de_passe_change_le": next(
                (_date(c.get("createdDate")) for c in moyens if c["type"] == "password"), None
            ),
            "appareils": _appareils(moyens),
            "bloque": bool(blocage.get("disabled")),
            "echecs": blocage.get("numFailures", 0),
            "sessions": [_session(s) for s in self._lire(f"/users/{sujet}/sessions")],
            "connexions": self.connexions(user=sujet, max=20),
        }

    def sessions(self) -> list[dict]:
        client = self._lire("/clients", clientId=INTERFACE)[0]["id"]
        return [
            _session(s) for s in self._lire(f"/clients/{client}/user-sessions", max=COMPTES_MAX)
        ]

    def connexions(self, **filtres) -> list[dict]:
        evenements = self._lire("/events", type=["LOGIN", "LOGIN_ERROR"], **filtres)
        return [
            {
                "sujet": e.get("userId"), "reussie": e["type"] == "LOGIN",
                "identifiant": (e.get("details") or {}).get("username"),
                "adresse": e.get("ipAddress"), "date_utc": _date(e["time"]),
            }
            for e in evenements
        ]  # fmt: skip

    def dernieres_connexions(self) -> dict[str, str]:
        dernieres: dict[str, str] = {}
        for e in self._lire("/events", type="LOGIN", max=EVENEMENTS_MAX):
            if (sujet := e.get("userId")) and e["type"] == "LOGIN":
                dernieres[sujet] = max(dernieres.get(sujet, ""), _date(e["time"]))
        return dernieres

    def verifier_libre(self, *, identifiant: str | None = None, courriel: str | None = None):
        if identifiant and self._lire("/users", username=identifiant, exact="true"):
            raise Refus(409, "Cet identifiant est déjà utilisé.")
        if courriel and self._lire("/users", email=courriel, exact="true"):
            raise Refus(409, "Ce courriel est déjà utilisé.")

    def creer(self, *, identifiant, prenom, nom, courriel, roles, mot_de_passe) -> str:
        r = self._appeler("POST", "/users", json={
            "username": identifiant, "firstName": prenom, "lastName": nom, "email": courriel,
            "enabled": True, "credentials": [_provisoire(mot_de_passe)],
        })  # fmt: skip
        sujet = r.headers["Location"].rsplit("/", 1)[1]
        self.changer_roles(sujet, set(), set(roles))
        return sujet

    def changer_roles(self, sujet: str, avant: set[str], apres: set[str]) -> None:
        # Retirer d'abord : une panne entre les deux laisse trop peu de droits, jamais trop.
        for methode, noms in (("DELETE", avant - apres), ("POST", apres - avant)):
            if noms:
                roles = [self._lire(f"/roles/{nom}") for nom in sorted(noms)]
                self._appeler(methode, f"/users/{sujet}/role-mappings/realm", json=roles)

    def changer_identite(self, sujet: str, *, prenom: str, nom: str, courriel: str) -> None:
        u = self._utilisateur(sujet) | {"firstName": prenom, "lastName": nom, "email": courriel}
        # Non envoyés, ils ne changent pas : une désactivation faite au même instant reste en place.
        for champ in ("enabled", "requiredActions"):
            u.pop(champ, None)
        self._appeler("PUT", f"/users/{sujet}", json=u)

    def activer(self, sujet: str, actif: bool) -> None:
        self._appeler("PUT", f"/users/{sujet}", json=self._utilisateur(sujet) | {"enabled": actif})

    def fermer_sessions(self, sujet: str) -> None:
        self._appeler("POST", f"/users/{sujet}/logout")

    def debloquer(self, sujet: str) -> None:
        self._appeler("DELETE", f"/attack-detection/brute-force/users/{sujet}")

    def reinitialiser(self, sujet: str, mot_de_passe: str) -> None:
        # Fermer d'abord : l'ancien accès ne doit pas survivre à une panne au milieu.
        self.fermer_sessions(sujet)
        self._appeler("PUT", f"/users/{sujet}/reset-password", json=_provisoire(mot_de_passe))
        self._retirer_moyens(sujet, lambda c: c["type"] != "password")
        self.debloquer(sujet)

    def oublier_appareils(self, sujet: str) -> None:
        # Retirer d'abord : une session fermée avant pourrait se rouvrir sans code.
        self._retirer_moyens(sujet, lambda c: c["type"] == APPAREIL)
        self.fermer_sessions(sujet)

    def telephones(self, sujet: str) -> list[dict]:
        """Le plus récent d'abord. Plusieurs seulement si un changement n'est pas fini."""
        return [_telephone(c) for c in _codes(self._lire(f"/users/{sujet}/credentials"))]

    def garder_telephone(self, sujet: str, garde: str) -> None:
        self._retirer_moyens(sujet, lambda c: c["type"] == "otp" and c["id"] != garde)

    def _retirer_moyens(self, sujet: str, concerne: Callable[[dict], bool]) -> None:
        for c in self._lire(f"/users/{sujet}/credentials"):
            if concerne(c):
                self._appeler("DELETE", f"/users/{sujet}/credentials/{c['id']}")


def _provisoire(mot_de_passe: str) -> dict:
    return {"type": "password", "value": mot_de_passe, "temporary": True}


def _codes(moyens: list[dict]) -> list[dict]:
    return sorted(
        (c for c in moyens if c["type"] == "otp"), key=lambda c: c["createdDate"], reverse=True
    )


def _telephone(c: dict) -> dict:
    return {"id": c["id"], "nom": c.get("userLabel") or None, "ajoute_le": _date(c["createdDate"])}


def _appareils(moyens: list[dict]) -> list[dict]:
    """Ceux qui dispensent encore du code : un changement de mot de passe ou de code les annule."""
    acces = max((c["createdDate"] for c in moyens if c["type"] in ("password", "otp")), default=0)
    suite = []
    for c in moyens:
        if c["type"] == APPAREIL and c["createdDate"] >= acces:
            confiance = json.loads(c["credentialData"])
            if confiance["expire"] > time.time() * 1000:
                suite.append({
                    "id": c["id"], "nom": confiance["nom"], "ajoute_le": _date(c["createdDate"]),
                    "expire_le": _date(confiance["expire"]),
                })  # fmt: skip
    return suite


def _session(s: dict) -> dict:
    return {
        "id": s["id"], "sujet": s.get("userId"), "identifiant": s.get("username"),
        "adresse": s.get("ipAddress"), "debut": _date(s.get("start")),
        "derniere_activite": _date(s.get("lastAccess")),
    }  # fmt: skip
