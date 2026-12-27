"""API d'administration. Une action sur un compte est inscrite au journal avant d'être faite."""

import logging
import os
import secrets
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal

import httpx2
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

from .comptes import Comptes
from .plateforme import Noyau, Refus, Registre

ADMINISTRATEUR = "administrateur"
# Le motif inscrit quand une personne agit sur son propre compte.
DEMANDE = "À la demande de la personne"
journal_technique = logging.getLogger("forensicx.administration")

Texte = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=255, pattern=r"^[^\x00-\x1f]*$"
    ),
]
Motif = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=2000, pattern=r"^[^\x00]*$"),
]
Courriel = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, to_lower=True, max_length=255, pattern=r"^[^@\s]+@[^@\s]+$"
    ),
]
Identifiant = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, to_lower=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$"
    ),
]
Sujet = Annotated[str, StringConstraints(pattern=r"^[0-9a-f-]{36}$")]


def _roles_compatibles(roles: set[str]) -> set[str]:
    if ADMINISTRATEUR in roles and len(roles) > 1:
        raise ValueError("un compte administrateur n'a aucun autre rôle")
    return roles


Role = Literal["administrateur", "analyste", "auditeur", "gardien", "responsable"]
Roles = Annotated[set[Role], Field(min_length=1), AfterValidator(_roles_compatibles)]


class AvecMotif(BaseModel):
    motif: Motif


class Identite(AvecMotif):
    prenom: Texte
    nom: Texte
    courriel: Courriel
    roles: Roles


class MonIdentite(BaseModel):
    """Ni identifiant ni rôle : un champ de plus est refusé, pas ignoré."""

    model_config = ConfigDict(extra="forbid")
    prenom: Texte
    nom: Texte
    courriel: Courriel


class NouveauCompte(Identite):
    identifiant: Identifiant


@dataclass(frozen=True)
class Contexte:
    comptes: Comptes
    registre: Registre
    noyau: Noyau


@dataclass(frozen=True)
class Connecte:
    sujet: str
    autorisation: str


class Administrateur(Connecte):
    """Son rôle vient d'être vérifié dans Keycloak."""


def contexte(request: Request) -> Contexte:
    return request.app.state.contexte


Ctx = Annotated[Contexte, Depends(contexte)]


def _moi(ctx: Contexte, autorisation: str) -> dict:
    if not autorisation:
        raise HTTPException(401, "Connexion requise.", {"WWW-Authenticate": "Bearer"})
    return ctx.registre.moi(autorisation)


def connecte(ctx: Ctx, authorization: Annotated[str, Header()] = "") -> Connecte:
    return Connecte(_moi(ctx, authorization)["sujet"], authorization)


def titulaire(ctx: Ctx, c: Annotated[Connecte, Depends(connecte)]) -> tuple[Connecte, dict]:
    """La personne et sa fiche. Un compte désactivé garde un jeton valable quelques minutes."""
    fiche = ctx.comptes.lire(c.sujet)
    if not fiche["actif"]:
        raise HTTPException(403, "Ce compte est désactivé.")
    return c, fiche


Titulaire = Annotated[tuple[Connecte, dict], Depends(titulaire)]


def administrateur(ctx: Ctx, authorization: Annotated[str, Header()] = "") -> Administrateur:
    moi = _moi(ctx, authorization)
    # Le jeton dit ce qui était vrai il y a cinq minutes au plus ; Keycloak, ce qui l'est encore.
    if ADMINISTRATEUR in moi["roles"]:
        fiche = ctx.comptes.lire(moi["sujet"])
        if fiche["actif"] and ADMINISTRATEUR in fiche["roles"]:
            return Administrateur(moi["sujet"], authorization)
    raise HTTPException(403, "Rôle requis : administrateur.")


Admin = Annotated[Administrateur, Depends(administrateur)]

sante = APIRouter()
api = APIRouter(prefix="/api/administration")
# Ouvert à toute personne connectée, sur son seul compte.
personnel = APIRouter(prefix="/api/administration/mon-compte")


@sante.get("/sante")
def etat_du_service() -> dict:
    return {"etat": "ok"}


def _cible(ctx: Contexte, a: Administrateur, sujet: str) -> dict:
    """Il reste ainsi toujours un administrateur actif : celui qui agit."""
    if sujet == a.sujet:
        raise HTTPException(
            409,
            "Vous ne pouvez pas modifier votre propre compte. Demandez à un autre administrateur,"
            " ou utilisez gerer.py sur le serveur.",
        )
    return ctx.comptes.lire(sujet)


def _agir(
    ctx: Contexte, a: Connecte, action: str, motif: str, identifiant: str,
    sujet: str | None, faire: Callable[[], object], details: dict[str, str | None] | None = None,
) -> dict:  # fmt: skip
    entree = {"identifiant": identifiant, "sujet": sujet}
    avertissement = ctx.registre.inscrire(
        a.autorisation, action=action, motif=motif, details=details, **entree
    )
    try:
        faire()
    except Exception as e:
        # Le journal annonce une action qui n'est pas faite, ou qui ne l'est qu'en partie.
        try:
            ctx.registre.inscrire(
                a.autorisation, action="administration_echouee", details={"action": action},
                motif=e.detail if isinstance(e, Refus) else "Erreur inattendue", **entree,
            )  # fmt: skip
        except Refus as echec:
            journal_technique.error("Échec de « %s » non inscrit : %s", action, echec)
        raise
    return {"avertissement": avertissement}


def _ecarts(fiche: dict, identite: dict[str, str]) -> dict[str, str | None]:
    """Ce qui change, avec la valeur d'avant : le journal garde les deux."""
    details = {}
    for champ, valeur in identite.items():
        if valeur != fiche[champ]:
            details |= {champ: valeur, f"{champ}_avant": fiche[champ] or None}
    return details


def _liste(roles) -> str:
    return ", ".join(sorted(roles))


@api.get("/comptes")
def lister(ctx: Ctx, a: Admin) -> list[dict]:
    try:
        affaires = ctx.registre.etat(a.autorisation)["affaires_par_compte"]
    except Refus:
        affaires = None
    return [
        c | {"affaires": None if affaires is None else affaires.get(c["sujet"], 0)}
        for c in ctx.comptes.lister()
    ]


@api.post("/comptes", status_code=201)
def creer(corps: NouveauCompte, ctx: Ctx, a: Admin) -> dict:
    ctx.comptes.verifier_libre(identifiant=corps.identifiant, courriel=corps.courriel)
    mot_de_passe = secrets.token_urlsafe(12)
    champs = corps.model_dump(include={"identifiant", "prenom", "nom", "courriel", "roles"})
    suite = _agir(
        ctx, a, "compte_cree", corps.motif, corps.identifiant, None,
        lambda: ctx.comptes.creer(**champs, mot_de_passe=mot_de_passe),
        {"nom": f"{corps.prenom} {corps.nom}", "roles": _liste(corps.roles)},
    )  # fmt: skip
    return suite | {"mot_de_passe": mot_de_passe}


@api.get("/comptes/{sujet}")
def lire(sujet: Sujet, ctx: Ctx, _: Admin) -> dict:
    return ctx.comptes.lire(sujet) | ctx.comptes.detail(sujet)


@api.patch("/comptes/{sujet}")
def modifier(sujet: Sujet, corps: Identite, ctx: Ctx, a: Admin) -> dict:
    fiche = _cible(ctx, a, sujet)
    identite = corps.model_dump(include={"prenom", "nom", "courriel"})
    details = _ecarts(fiche, identite)
    avant, apres = set(fiche["roles"]), set(corps.roles)
    if avant != apres:
        details |= {"roles": _liste(apres), "roles_avant": _liste(avant) or None}
    if not details:
        raise HTTPException(409, "Rien n'a changé.")
    if "courriel" in details:
        ctx.comptes.verifier_libre(courriel=corps.courriel)

    def faire():
        if any(champ in details for champ in identite):
            ctx.comptes.changer_identite(sujet, **identite)
        if avant != apres:
            ctx.comptes.changer_roles(sujet, avant, apres)
            # Les nouveaux droits s'appliquent à la prochaine connexion, pas à la fin de la session.
            ctx.comptes.fermer_sessions(sujet)

    return _agir(ctx, a, "compte_modifie", corps.motif, fiche["identifiant"], sujet, faire, details)


@api.post("/comptes/{sujet}/desactivation")
def desactiver(sujet: Sujet, corps: AvecMotif, ctx: Ctx, a: Admin) -> dict:
    fiche = _cible(ctx, a, sujet)
    if not fiche["actif"]:
        raise HTTPException(409, "Ce compte est déjà désactivé.")

    def faire():
        ctx.comptes.activer(sujet, False)
        ctx.comptes.fermer_sessions(sujet)

    return _agir(ctx, a, "compte_desactive", corps.motif, fiche["identifiant"], sujet, faire)


@api.post("/comptes/{sujet}/reactivation")
def reactiver(sujet: Sujet, corps: AvecMotif, ctx: Ctx, a: Admin) -> dict:
    fiche = _cible(ctx, a, sujet)
    if fiche["actif"]:
        raise HTTPException(409, "Ce compte est déjà actif.")
    return _agir(
        ctx, a, "compte_reactive", corps.motif, fiche["identifiant"], sujet,
        lambda: ctx.comptes.activer(sujet, True), {"roles": _liste(fiche["roles"]) or None},
    )  # fmt: skip


@api.post("/comptes/{sujet}/reinitialisation")
def reinitialiser(sujet: Sujet, corps: AvecMotif, ctx: Ctx, a: Admin) -> dict:
    fiche = _cible(ctx, a, sujet)
    mot_de_passe = secrets.token_urlsafe(12)
    return _agir(
        ctx, a, "compte_reinitialise", corps.motif, fiche["identifiant"], sujet,
        lambda: ctx.comptes.reinitialiser(sujet, mot_de_passe),
    ) | {"mot_de_passe": mot_de_passe}  # fmt: skip


@api.post("/comptes/{sujet}/deverrouillage")
def deverrouiller(sujet: Sujet, corps: AvecMotif, ctx: Ctx, a: Admin) -> dict:
    fiche = _cible(ctx, a, sujet)
    return _agir(
        ctx, a, "compte_deverrouille", corps.motif, fiche["identifiant"], sujet,
        lambda: ctx.comptes.debloquer(sujet),
    )  # fmt: skip


@api.post("/comptes/{sujet}/fermeture-sessions")
def fermer_sessions(sujet: Sujet, corps: AvecMotif, ctx: Ctx, a: Admin) -> dict:
    fiche = _cible(ctx, a, sujet)
    return _agir(
        ctx, a, "sessions_fermees", corps.motif, fiche["identifiant"], sujet,
        lambda: ctx.comptes.fermer_sessions(sujet),
    )  # fmt: skip


@api.post("/comptes/{sujet}/retrait-appareils")
def retirer_appareils(sujet: Sujet, corps: AvecMotif, ctx: Ctx, a: Admin) -> dict:
    fiche = _cible(ctx, a, sujet)
    return _agir(
        ctx, a, "appareils_retires", corps.motif, fiche["identifiant"], sujet,
        lambda: ctx.comptes.oublier_appareils(sujet),
    )  # fmt: skip


@personnel.get("")
def lire_mon_compte(ctx: Ctx, t: Titulaire) -> dict:
    c, fiche = t
    return fiche | ctx.comptes.detail(c.sujet)


@personnel.patch("")
def modifier_mon_compte(corps: MonIdentite, ctx: Ctx, t: Titulaire) -> dict:
    """L'identifiant, qui figure au journal des preuves, et les rôles restent hors de portée."""
    c, fiche = t
    identite = corps.model_dump()
    details = _ecarts(fiche, identite)
    if not details:
        raise HTTPException(409, "Rien n'a changé.")
    if "courriel" in details:
        ctx.comptes.verifier_libre(courriel=corps.courriel)
    return _agir(
        ctx, c, "fiche_modifiee", DEMANDE, fiche["identifiant"], c.sujet,
        lambda: ctx.comptes.changer_identite(c.sujet, **identite), details,
    )  # fmt: skip


@personnel.post("/remplacement-telephone")
def remplacer_mon_telephone(ctx: Ctx, t: Titulaire) -> dict:
    """Le nouveau est déjà enregistré par Keycloak ; l'ancien cesse ici de donner des codes."""
    c, fiche = t
    telephones = ctx.comptes.telephones(c.sujet)
    if len(telephones) < 2:
        raise HTTPException(409, "Un seul téléphone est enregistré : il n'y a rien à remplacer.")
    garde = telephones[0]["id"]
    return _agir(
        ctx, c, "telephone_remplace", DEMANDE, fiche["identifiant"], c.sujet,
        lambda: ctx.comptes.garder_telephone(c.sujet, garde),
    )  # fmt: skip


@personnel.post("/retrait-appareils")
def oublier_mes_appareils(ctx: Ctx, t: Titulaire) -> dict:
    """Sans risque pour le compte : le code est redemandé partout."""
    c, fiche = t
    return _agir(
        ctx, c, "appareils_oublies", DEMANDE, fiche["identifiant"], c.sujet,
        lambda: ctx.comptes.oublier_appareils(c.sujet),
    )  # fmt: skip


@api.get("/sessions")
def sessions(ctx: Ctx, _: Admin) -> list[dict]:
    return ctx.comptes.sessions()


def _comptes(ctx: Contexte) -> dict:
    comptes = ctx.comptes.lister()
    actifs = [c for c in comptes if c["actif"]]
    limite = datetime.now(UTC) - timedelta(days=1)
    recentes = ctx.comptes.connexions(max=1000, dateFrom=f"{limite:%Y-%m-%d}")
    echecs = [
        c for c in recentes
        if not c["reussie"] and datetime.fromisoformat(c["date_utc"]) > limite
    ]  # fmt: skip
    return {
        "actifs": len(actifs),
        "desactives": len(comptes) - len(actifs),
        "sans_role": sum(not c["roles"] for c in actifs),
        "par_role": Counter(r for c in actifs for r in c["roles"]),
        "sessions": len(ctx.comptes.sessions()),
        "echecs_24h": len(echecs),
        "derniers_echecs": echecs[:5],
    }


def _machine() -> dict:
    """Vus du conteneur, ces deux fichiers décrivent le serveur entier."""
    memoire = {
        ligne.split(":")[0]: int(ligne.split()[1]) * 1024
        for ligne in Path("/proc/meminfo").read_text().splitlines()
    }
    return {
        "memoire_totale": memoire["MemTotal"], "memoire_disponible": memoire["MemAvailable"],
        "charge": float(Path("/proc/loadavg").read_text().split()[0]), "coeurs": os.cpu_count(),
    }  # fmt: skip


def _disques(*listes: list[dict]) -> list[dict]:
    """Réunit les dossiers d'un même disque : sa place libre ne compte qu'une fois."""
    disques: dict = {}
    for d in (d for liste in listes for d in liste):
        cle = d["disque"] if d["disque"] is not None else d["nom"]
        disques.setdefault(cle, {"total": d["total"], "libre": d["libre"], "contenu": []})[
            "contenu"
        ].append(d["nom"])
    return list(disques.values())


@api.get("/etat")
def etat(ctx: Ctx, a: Admin) -> dict:
    """Une partie en panne ne cache pas les autres : elle vaut null, avec son message."""
    parties, pannes = {}, {}
    for nom, lire_partie in (
        ("registre", lambda: ctx.registre.etat(a.autorisation)),
        ("noyau", ctx.noyau.etat),
        ("comptes", lambda: _comptes(ctx)),
        ("machine", _machine),
    ):
        try:
            parties[nom] = lire_partie()
        except Refus as e:
            parties[nom], pannes[nom] = None, e.detail
    registre, noyau = parties["registre"] or {}, parties["noyau"] or {}
    registre.pop("affaires_par_compte", None)
    return {
        "releve_le": datetime.now(UTC).isoformat(timespec="seconds"),
        "pannes": pannes,
        "disques": _disques(registre.pop("disques", []), noyau.pop("disques", [])),
        "registre": parties["registre"], "moteurs": noyau.get("moteurs"),
        "comptes": parties["comptes"], "machine": parties["machine"],
    }  # fmt: skip


def creer_application(ouvrir: Callable[[], Contexte]) -> FastAPI:
    app = FastAPI(title="Administration FORENSIC-X", docs_url=None, redoc_url=None,
                  openapi_url=None)  # fmt: skip
    app.state.contexte = ouvrir()
    app.include_router(sante)
    app.include_router(api)
    app.include_router(personnel)
    app.add_exception_handler(
        Refus, lambda _, refus: JSONResponse({"detail": refus.detail}, refus.code)
    )
    return app


# Les services ferment une connexion inutilisée après 5 s, comme le client par défaut. La réutiliser
# à cet instant échoue : on l'abandonne bien avant.
CONNEXIONS = httpx2.Limits(max_connections=100, max_keepalive_connections=20, keepalive_expiry=2)


def contexte_environnement() -> Contexte:
    e = os.environ
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx2").setLevel(logging.WARNING)

    def client(variable: str) -> httpx2.Client:
        return httpx2.Client(base_url=e[variable], timeout=30, trust_env=False, limits=CONNEXIONS)

    secret = Path(e["FORENSICX_SECRET_ADMINISTRATION"]).read_text().strip()
    return Contexte(
        Comptes(
            client("FORENSICX_COMPTES"), Path(e["FORENSICX_SECRET_COMPTES"]).read_text().strip()
        ),
        Registre(client("FORENSICX_REGISTRE"), secret),
        Noyau(client("FORENSICX_NOYAU"), secret),
    )


def application() -> FastAPI:
    """Point d'entrée : uvicorn --factory forensicx_administration.api:application"""
    return creer_application(contexte_environnement)
