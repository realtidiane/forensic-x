"""API du registre. Aucune route ne renvoie le contenu d'un original ou d'une copie."""

import hmac
import logging
import os
import time
from collections.abc import Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

import anyio
import psycopg
from anyio import from_thread, to_thread
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg_pool import ConnectionPool
from pydantic import AwareDatetime, BaseModel, Field, StringConstraints
from starlette.requests import ClientDisconnect

from . import administration, cles, membres, scelles
from .coffre import Coffre, CoffreFichiers
from .erreurs import ErreurIntegrite, ErreurRegistre
from .identite import JetonInvalide, Personne, Role, Verificateur
from .registre import Reception, Registre, lire_empreinte

DELAI_RECEPTION = 15 * 60
journal_technique = logging.getLogger("forensicx.registre")

# PostgreSQL refuse le caractère nul.
Texte = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=2000, pattern=r"^[^\x00]*$"),
]


@dataclass(frozen=True)
class Contexte:
    pool: ConnectionPool
    coffre: Coffre
    verificateur: Verificateur
    copies: Path
    scelles: Path
    cle_scelle: Ed25519PrivateKey
    secret_noyau: str
    secret_administration: str


@dataclass(frozen=True)
class ReceptionEnAttente:
    affaire_id: UUID
    sujet: str
    reception: Reception
    sha256: str | None
    expire: float


class NouvelleAffaire(BaseModel):
    reference: Texte
    intitule: Texte
    # Données publiques ou fictives seulement. Ne se change plus ensuite.
    essai: bool = False
    # Permettre d'envoyer des constats à une IA extérieure. Le responsable peut changer d'avis.
    ia: bool = False


class Motif(BaseModel):
    motif: Texte


class NouveauMembre(BaseModel):
    sujet: Texte


class NouvelleReception(BaseModel):
    nom: Texte
    nature: Texte
    remettant: Texte
    lieu: Texte
    recue_le: AwareDatetime
    methode: Texte
    motif: Texte
    autorisation: Texte
    conserver_jusqu_au: date
    sha256: Texte | None = None


class Horloge(Motif):
    avance_s: int


class DemandeAnalyse(Motif):
    analyse_id: UUID
    outil: Texte
    # Ce qui est cherché dans la copie, si ce n'est pas toute la copie.
    objet: Texte | None = None


Sha256 = Annotated[str, StringConstraints(pattern="^[0-9a-f]{64}$")]


class NouvelExport(Motif):
    sha256: Sha256


class AvisLien(Motif):
    genre: Annotated[Texte, StringConstraints(max_length=50)]
    valeur: Annotated[Texte, StringConstraints(max_length=300)]
    sha256: Sha256
    decision: Literal["confirme", "rejete"]


class ConstatCite(BaseModel):
    analyse_id: UUID
    numero: Annotated[int, Field(ge=1)]


class NouvellePhrase(BaseModel):
    phrase_id: UUID
    nature: Literal["fait", "interpretation"]
    texte: Texte
    constats: Annotated[list[ConstatCite], Field(min_length=1, max_length=20)]
    sha256: Sha256
    envoi_id: UUID | None = None


class DecisionAssistant(Motif):
    autorise: bool


class EnvoiAssistant(BaseModel):
    envoi_id: UUID
    sha256: Sha256
    modele: Annotated[Texte, StringConstraints(max_length=100)]
    constats: Annotated[int, Field(ge=1, le=1000)]


class FinAnalyse(BaseModel):
    etat: Literal["terminee", "partielle", "echouee", "annulee"]
    version: Annotated[str, StringConstraints(max_length=200)]
    sha256_manifeste: Sha256 | None


porteur = HTTPBearer(auto_error=False)


def contexte(request: Request) -> Contexte:
    return request.app.state.contexte


def connexion(ctx: Annotated[Contexte, Depends(contexte)]) -> Iterator[psycopg.Connection]:
    with ctx.pool.connection() as conn:
        yield conn


Conn = Annotated[psycopg.Connection, Depends(connexion)]
Ctx = Annotated[Contexte, Depends(contexte)]


def identite(
    ctx: Ctx,
    jeton: Annotated[HTTPAuthorizationCredentials | None, Depends(porteur)],
) -> Personne:
    try:
        if jeton is None:
            raise JetonInvalide("Jeton absent.")
        p = ctx.verificateur.lire(jeton.credentials)
    except JetonInvalide as e:
        journal_technique.warning("Jeton refusé : %s", e)
        raise HTTPException(401, "Connexion requise.", {"WWW-Authenticate": "Bearer"}) from None
    if not p.roles:
        raise HTTPException(403, "Votre compte n'a aucun rôle dans FORENSIC-X.")
    return p


def personne(conn: Conn, p: Annotated[Personne, Depends(identite)]) -> Personne:
    if Role.ADMINISTRATEUR in p.roles:
        raise HTTPException(403, "Un compte administrateur n'ouvre aucune affaire.")
    membres.connaitre(conn, p.sujet, p.identifiant, p.nom)
    return p


def exiger_role(p: Personne, *roles: Role) -> None:
    if p.roles.isdisjoint(roles):
        raise HTTPException(403, f"Rôle requis : {' ou '.join(roles)}.")


def avec_role(*roles: Role) -> Callable[..., Personne]:
    def verifier(p: Annotated[Personne, Depends(personne)]) -> Personne:
        exiger_role(p, *roles)
        return p

    return verifier


def lecteur_des_comptes(p: Annotated[Personne, Depends(identite)]) -> Personne:
    exiger_role(p, Role.ADMINISTRATEUR, Role.AUDITEUR)
    return p


Connecte = Annotated[Personne, Depends(personne)]
Gardien = Annotated[Personne, Depends(avec_role(Role.GARDIEN))]
Analyste = Annotated[Personne, Depends(avec_role(Role.ANALYSTE))]
Responsable = Annotated[Personne, Depends(avec_role(Role.RESPONSABLE))]
Exportateur = Annotated[Personne, Depends(avec_role(Role.ANALYSTE, Role.RESPONSABLE))]
Controleur = Annotated[Personne, Depends(avec_role(Role.AUDITEUR, Role.GARDIEN))]


def registre(ctx: Ctx, conn: Conn) -> Registre:
    return Registre(conn, ctx.coffre)


Reg = Annotated[Registre, Depends(registre)]


def exiger_membre(conn: psycopg.Connection, affaire_id: UUID | None, p: Personne) -> UUID:
    """Répond « introuvable » dans tous les cas, pour ne pas révéler l'existence d'une affaire."""
    if affaire_id is None or not membres.est_membre(conn, affaire_id, p.sujet):
        raise HTTPException(404, "Introuvable.")
    return affaire_id


def _sceller(ctx: Contexte, conn: psycopg.Connection) -> str | None:
    """Renvoie un avertissement si le scellé a échoué : l'opération, elle, est déjà inscrite."""
    try:
        scelles.sceller(conn, ctx.scelles, ctx.cle_scelle)
    except (ErreurRegistre, OSError) as e:
        journal_technique.error("Scellé impossible : %s", e)
        return f"Opération inscrite, mais pas scellée : {e}"
    return None


api = APIRouter(prefix="/api")


@api.get("/sante")
def sante(conn: Conn) -> dict:
    conn.execute("SELECT 1 FROM registre.affaire LIMIT 1")
    return {"etat": "ok"}


@api.get("/moi")
def moi(conn: Conn, p: Annotated[Personne, Depends(identite)], request: Request) -> dict:
    # Un administrateur n'est pas proposé comme membre d'une affaire.
    if Role.ADMINISTRATEUR not in p.roles:
        membres.connaitre(conn, p.sujet, p.identifiant, p.nom)
    return {
        "identifiant": p.identifiant, "nom": p.nom, "sujet": p.sujet, "roles": sorted(p.roles),
        "alerte": request.app.state.alerte,
    }  # fmt: skip


@api.get("/utilisateurs")
def utilisateurs(conn: Conn, _: Responsable) -> list[dict]:
    return membres.lister_utilisateurs(conn)


@api.get("/moi/avis")
def avis(conn: Conn, p: Annotated[Personne, Depends(identite)]) -> list[dict]:
    """Ce qu'un administrateur a fait à ce compte, et les droits de tout lire donnés."""
    voit_auditeurs = not p.roles.isdisjoint({Role.RESPONSABLE, Role.AUDITEUR})
    return administration.avis(conn, p.sujet, p.identifiant, auditeurs=voit_auditeurs)


@api.get("/journal-des-comptes")
def journal_des_comptes(
    conn: Conn, _: Annotated[Personne, Depends(lecteur_des_comptes)],
    avant: Annotated[int | None, Query(ge=1)] = None,
    identifiant: Annotated[str | None, Query(max_length=255, pattern=r"^[^\x00]*$")] = None,
) -> list[dict]:  # fmt: skip
    return administration.lister(conn, avant=avant, identifiant=identifiant)


@api.get("/affaires")
def affaires(r: Reg, p: Connecte) -> list[dict]:
    return r.lister_affaires(None if Role.AUDITEUR in p.roles else p.sujet)


@api.get("/activite")
def activite(r: Reg, p: Connecte) -> dict:
    return r.activite(None if Role.AUDITEUR in p.roles else p.sujet)


@api.post("/affaires", status_code=201)
def ouvrir_affaire(corps: NouvelleAffaire, ctx: Ctx, conn: Conn, r: Reg, p: Responsable) -> dict:
    with conn.transaction():
        identifiant = r.ouvrir_affaire(
            reference=corps.reference, intitule=corps.intitule, responsable=p.identifiant,
            acteur=p.acteur, essai=corps.essai,
        )  # fmt: skip
        membres.ajouter(conn, identifiant, p.sujet, acteur=p.acteur)
        if corps.ia:
            r.decider_assistant(
                identifiant, acteur=p.acteur, motif="Choisi à l'ouverture", autorise=True
            )
    return {"id": identifiant, "avertissement": _sceller(ctx, conn)}


def affaire_lisible(affaire_id: UUID, conn: Conn, p: Connecte) -> UUID:
    if Role.AUDITEUR in p.roles:
        return affaire_id
    return exiger_membre(conn, affaire_id, p)


Lisible = Annotated[UUID, Depends(affaire_lisible)]


@api.get("/affaires/{affaire_id}")
def affaire(affaire_id: Lisible, conn: Conn, r: Reg) -> dict:
    fiche = r.lire_affaire(affaire_id)
    if fiche is None:
        raise HTTPException(404, "Introuvable.")
    return fiche | {"membres": membres.lister(conn, affaire_id)}


@api.get("/affaires/{affaire_id}/historique")
def historique(affaire_id: Lisible, r: Reg) -> list[dict]:
    return r.historique(affaire_id)


@api.post("/affaires/{affaire_id}/membres", status_code=204)
def ajouter_membre(affaire_id: UUID, corps: NouveauMembre, conn: Conn, p: Responsable) -> None:
    exiger_membre(conn, affaire_id, p)
    membres.ajouter(conn, affaire_id, corps.sujet, acteur=p.acteur)


@api.delete("/affaires/{affaire_id}/membres/{sujet}", status_code=204)
def retirer_membre(affaire_id: UUID, sujet: str, conn: Conn, p: Responsable) -> None:
    exiger_membre(conn, affaire_id, p)
    if sujet == p.sujet:
        raise ErreurRegistre("Vous ne pouvez pas vous retirer vous-même de l'affaire.")
    membres.retirer(conn, affaire_id, sujet, acteur=p.acteur)


@api.post("/affaires/{affaire_id}/cloture")
def cloturer(affaire_id: UUID, corps: Motif, ctx: Ctx, conn: Conn, r: Reg, p: Responsable) -> dict:
    exiger_membre(conn, affaire_id, p)
    r.cloturer_affaire(affaire_id, acteur=p.acteur, motif=corps.motif)
    return {"avertissement": _sceller(ctx, conn)}


@api.post("/affaires/{affaire_id}/exports", status_code=201)
def inscrire_export(
    affaire_id: UUID, corps: NouvelExport, ctx: Ctx, conn: Conn, r: Reg, p: Exportateur
) -> dict:
    """Appelée par le noyau avec le jeton de la personne, avant de lui remettre l'archive."""
    exiger_membre(conn, affaire_id, p)
    r.inscrire_export(affaire_id, acteur=p.acteur, motif=corps.motif, sha256=corps.sha256)
    return {"avertissement": _sceller(ctx, conn)}


@api.post("/affaires/{affaire_id}/liens", status_code=204)
def donner_avis(affaire_id: UUID, corps: AvisLien, conn: Conn, r: Reg, p: Analyste) -> None:
    """Appelée par le noyau, qui a vérifié que le lien existe dans cet état."""
    exiger_membre(conn, affaire_id, p)
    r.donner_avis(
        affaire_id, acteur=p.acteur, motif=corps.motif, confirme=corps.decision == "confirme",
        genre=corps.genre, valeur=corps.valeur, sha256=corps.sha256,
    )  # fmt: skip


@api.post("/affaires/{affaire_id}/phrases", status_code=204)
def ajouter_phrase(
    affaire_id: UUID, corps: NouvellePhrase, conn: Conn, r: Reg, p: Analyste
) -> None:
    """Appelée par le noyau, qui a vérifié que les constats existent et calculé leur empreinte."""
    exiger_membre(conn, affaire_id, p)
    r.ajouter_phrase(affaire_id, acteur=p.acteur, **corps.model_dump(mode="json"))


@api.post("/affaires/{affaire_id}/phrases/{phrase_id}/retrait", status_code=204)
def retirer_phrase(
    affaire_id: UUID, phrase_id: UUID, corps: Motif, conn: Conn, r: Reg, p: Analyste
) -> None:
    exiger_membre(conn, affaire_id, p)
    r.retirer_phrase(affaire_id, phrase_id, acteur=p.acteur, motif=corps.motif)


@api.post("/affaires/{affaire_id}/assistant", status_code=204)
def decider_assistant(
    affaire_id: UUID, corps: DecisionAssistant, conn: Conn, r: Reg, p: Responsable
) -> None:
    """Autorise, ou non, l'envoi de constats de cette affaire à une IA extérieure."""
    exiger_membre(conn, affaire_id, p)
    r.decider_assistant(affaire_id, acteur=p.acteur, motif=corps.motif, autorise=corps.autorise)


@api.post("/affaires/{affaire_id}/assistant/envois", status_code=204)
def inscrire_envoi(
    affaire_id: UUID, corps: EnvoiAssistant, conn: Conn, r: Reg, p: Analyste
) -> None:
    """Appelée par le noyau avant l'envoi : sans cette inscription, rien ne part."""
    exiger_membre(conn, affaire_id, p)
    r.inscrire_envoi(affaire_id, acteur=p.acteur, **corps.model_dump(mode="json"))


@api.post("/affaires/{affaire_id}/rapports", status_code=201)
def valider_rapport(
    affaire_id: UUID, corps: NouvelExport, ctx: Ctx, conn: Conn, r: Reg, p: Responsable
) -> dict:
    """Appelée par le noyau, qui garde le rapport dont voici l'empreinte."""
    exiger_membre(conn, affaire_id, p)
    r.valider_rapport(affaire_id, acteur=p.acteur, motif=corps.motif, sha256=corps.sha256)
    return {"avertissement": _sceller(ctx, conn)}


@api.post("/affaires/{affaire_id}/receptions", status_code=201)
def preparer_reception(
    affaire_id: UUID, corps: NouvelleReception, request: Request, conn: Conn, p: Gardien
) -> dict:
    """Première étape d'un dépôt : les renseignements. Le contenu suit dans une autre requête."""
    exiger_membre(conn, affaire_id, p)
    if corps.conserver_jusqu_au < date.today():
        raise ErreurRegistre("La date de fin de conservation est déjà passée.")
    if corps.sha256 is not None:
        # Vérifiée ici aussi : le contenu, parfois énorme, ne doit pas partir pour rien.
        lire_empreinte(corps.sha256)
    champs = corps.model_dump(exclude={"sha256"})
    attente = ReceptionEnAttente(
        affaire_id, p.sujet, Reception(**champs), corps.sha256, time.monotonic() + DELAI_RECEPTION
    )
    receptions = request.app.state.receptions
    for cle in [c for c, a in list(receptions.items()) if a.expire < time.monotonic()]:
        receptions.pop(cle, None)
    identifiant = uuid4()
    receptions[identifiant] = attente
    return {"id": identifiant}


class _FluxRequete:
    """Présente le corps d'une requête asynchrone comme un fichier lu depuis un autre fil."""

    def __init__(self, request: Request):
        self._morceaux = request.stream().__aiter__()
        self._reste = b""

    def read(self, taille: int) -> bytes:
        while not self._reste:
            try:
                self._reste = from_thread.run(self._morceaux.__anext__)
            except StopAsyncIteration:
                return b""
        morceau, self._reste = self._reste[:taille], self._reste[taille:]
        return morceau


def taille_annoncee(request: Request) -> int:
    try:
        return int(request.headers["content-length"])
    except (KeyError, ValueError):
        raise HTTPException(411, "Taille du fichier requise.") from None


@api.put("/receptions/{reception_id}/contenu", status_code=201)
async def deposer(
    reception_id: UUID, request: Request, ctx: Ctx, p: Annotated[Personne, Depends(identite)]
) -> dict:
    # Pas de dépendance à la base ici : elle garderait une seconde connexion pendant tout l'envoi,
    # et quelques dépôts simultanés suffiraient à bloquer le service.
    exiger_role(p, Role.GARDIEN)
    attente = request.app.state.receptions.get(reception_id)
    if attente is None or attente.sujet != p.sujet or attente.expire < time.monotonic():
        raise HTTPException(404, "Réception inconnue ou expirée.")
    taille = taille_annoncee(request)
    del request.app.state.receptions[reception_id]

    def enregistrer() -> dict:
        with ctx.pool.connection() as conn:
            exiger_membre(conn, attente.affaire_id, p)
            identifiant = Registre(conn, ctx.coffre).deposer(
                attente.affaire_id, _FluxRequete(request), attente.reception, acteur=p.acteur,
                sha256_attendu=attente.sha256, taille=taille,
            )  # fmt: skip
            return {"id": identifiant, "avertissement": _sceller(ctx, conn)}

    # Un dépôt peut durer longtemps : il ne doit pas occuper les fils des autres requêtes.
    return await to_thread.run_sync(enregistrer, limiter=request.app.state.limite_depots)


@api.post("/preuves/{preuve_id}/verification", status_code=204)
def verifier(preuve_id: UUID, conn: Conn, r: Reg, p: Gardien) -> None:
    exiger_membre(conn, r.affaire_de_preuve(preuve_id), p)
    r.verifier_preuve(preuve_id, acteur=p.acteur)


@api.post("/preuves/{preuve_id}/horloge")
def declarer_horloge(
    preuve_id: UUID, corps: Horloge, ctx: Ctx, conn: Conn, r: Reg, p: Analyste
) -> dict:
    exiger_membre(conn, r.affaire_de_preuve(preuve_id), p)
    r.declarer_avance(preuve_id, corps.avance_s, acteur=p.acteur, motif=corps.motif)
    return {"avertissement": _sceller(ctx, conn)}


@api.post("/preuves/{preuve_id}/copies", status_code=201)
def copier(preuve_id: UUID, corps: Motif, ctx: Ctx, conn: Conn, r: Reg, p: Analyste) -> dict:
    exiger_membre(conn, r.affaire_de_preuve(preuve_id), p)
    return {"id": r.creer_copie(preuve_id, ctx.copies, acteur=p.acteur, motif=corps.motif)}


@api.post("/copies/{copie_id}/destruction", status_code=204)
def detruire_copie(copie_id: UUID, corps: Motif, conn: Conn, r: Reg, p: Analyste) -> None:
    exiger_membre(conn, r.affaire_de_copie(copie_id), p)
    r.detruire_copie(copie_id, acteur=p.acteur, motif=corps.motif)


@api.post("/copies/{copie_id}/analyses", status_code=201)
def demander_analyse(
    copie_id: UUID, corps: DemandeAnalyse, conn: Conn, r: Reg, p: Analyste
) -> dict:
    """Appelée par le noyau avec le jeton de l'analyste : le registre reste seul juge des accès."""
    exiger_membre(conn, r.affaire_de_copie(copie_id), p)
    return r.demander_analyse(
        copie_id, corps.analyse_id, outil=corps.outil, acteur=p.acteur, motif=corps.motif,
        objet=corps.objet,
    )  # fmt: skip


@api.post("/analyses/{analyse_id}/annulation", status_code=204)
def annuler_analyse(analyse_id: UUID, corps: Motif, conn: Conn, p: Analyste, r: Reg) -> None:
    exiger_membre(conn, r.affaire_d_analyse(analyse_id), p)
    r.annuler_analyse(analyse_id, acteur=p.acteur, motif=corps.motif)


@api.post("/controle")
def controler(ctx: Ctx, conn: Conn, r: Reg, _: Controleur, complet: bool = False) -> list[dict]:
    anomalies = r.controler(relire_originaux=complet)
    anomalies += scelles.verifier(conn, ctx.scelles, ctx.cle_scelle.public_key())
    return [vars(a) for a in anomalies]


# Hors de /api : la passerelle ne publie pas ces routes.
interne = APIRouter(prefix="/interne")


def noyau(ctx: Ctx, x_forensicx_secret: Annotated[str, Header()] = "") -> None:
    if not hmac.compare_digest(x_forensicx_secret.encode(), ctx.secret_noyau.encode()):
        raise HTTPException(401, "Service inconnu.")


@interne.put("/analyses/{analyse_id}/extrait", status_code=201, dependencies=[Depends(noyau)])
async def deposer_extrait(
    analyse_id: UUID, nature: Texte, motif: Texte, sha256: Sha256, request: Request, ctx: Ctx,
    p: Annotated[Personne, Depends(identite)],
    prefixe: Literal["extrait", "journaux-web", "fichier"] = "extrait",
) -> dict:  # fmt: skip
    """Le noyau envoie ce qu'une analyse a sorti d'une preuve, à la demande d'un analyste.

    Le secret du noyau est exigé en plus du jeton : personne ne peut présenter un autre fichier
    comme extrait d'une preuve."""
    exiger_role(p, Role.ANALYSTE)
    taille = taille_annoncee(request)

    def enregistrer() -> dict:
        with ctx.pool.connection() as conn:
            r = Registre(conn, ctx.coffre)
            exiger_membre(conn, r.affaire_d_analyse(analyse_id), p)
            identifiant = r.deposer_extrait(
                analyse_id, _FluxRequete(request), nature=nature, remettant=p.nom,
                acteur=p.acteur, motif=motif, sha256=sha256, taille=taille, prefixe=prefixe,
            )  # fmt: skip
            return {"id": identifiant, "avertissement": _sceller(ctx, conn)}

    return await to_thread.run_sync(enregistrer, limiter=request.app.state.limite_depots)


def service_administration(
    ctx: Ctx, p: Annotated[Personne, Depends(identite)],
    x_forensicx_secret: Annotated[str, Header()] = "",
) -> Personne:  # fmt: skip
    """Le secret du service en plus du jeton : personne n'inscrit une action qui n'a pas lieu."""
    if not hmac.compare_digest(x_forensicx_secret.encode(), ctx.secret_administration.encode()):
        raise HTTPException(401, "Service inconnu.")
    exiger_role(p, Role.ADMINISTRATEUR)
    return p


Administrateur = Annotated[Personne, Depends(service_administration)]


class ActionCompte(Motif):
    action: administration.Action
    identifiant: Annotated[Texte, StringConstraints(max_length=255)]
    sujet: Annotated[Texte, StringConstraints(max_length=255)] | None = None
    details: dict[Annotated[str, StringConstraints(max_length=50)], Texte | None] = {}


@interne.post("/administration/journal", status_code=201)
def inscrire_action(corps: ActionCompte, ctx: Ctx, conn: Conn, p: Administrateur) -> dict:
    """Appelée avant chaque action sur un compte : sans inscription, l'action n'a pas lieu."""
    administration.inscrire(conn, acteur=p.acteur, **corps.model_dump())
    return {"avertissement": _sceller(ctx, conn)}


@interne.get("/administration/etat")
def etat_du_registre(ctx: Ctx, conn: Conn, request: Request, _: Administrateur) -> dict:
    """Des nombres seulement : ni référence, ni intitulé, ni nom de preuve."""
    return administration.etat(conn) | {
        "alerte": request.app.state.alerte,
        "disques": [
            administration.disque(nom, dossier)
            for nom, dossier in (
                ("Originaux", ctx.coffre.dossier),
                ("Copies de travail", ctx.copies),
                ("Scellés", ctx.scelles),
            )
        ],
    }


@interne.post("/analyses/{analyse_id}/fin", status_code=204, dependencies=[Depends(noyau)])
def conclure_analyse(analyse_id: UUID, corps: FinAnalyse, ctx: Ctx, conn: Conn, r: Reg) -> None:
    """L'analyste a pu se déconnecter : le noyau s'annonce avec un secret partagé."""
    r.conclure_analyse(
        analyse_id, acteur="noyau (service)", etat=corps.etat, version=corps.version,
        sha256=corps.sha256_manifeste,
    )  # fmt: skip
    _sceller(ctx, conn)


def _refuser(request: Request, erreur: ErreurRegistre) -> JSONResponse:
    code = 409 if isinstance(erreur, ErreurIntegrite) else 400
    return JSONResponse({"detail": str(erreur)}, code)


def _interrompu(request: Request, erreur: ClientDisconnect) -> JSONResponse:
    return JSONResponse({"detail": "Envoi interrompu."}, 400)


def _alerte_au_demarrage(ctx: Contexte) -> bool:
    """Un retour à un instantané de la machine se voit dès le démarrage, grâce aux scellés."""
    with ctx.pool.connection() as conn:
        anomalies = scelles.verifier(conn, ctx.scelles, ctx.cle_scelle.public_key())
    for a in anomalies:
        journal_technique.error("Au démarrage : [%s] %s", a.code, a.message)
    return bool(anomalies)


def creer_application(ouvrir: Callable[[], Contexte]) -> FastAPI:
    @asynccontextmanager
    async def cycle(app: FastAPI):
        ctx = ouvrir()
        with ctx.pool:
            app.state.contexte = ctx
            app.state.alerte = _alerte_au_demarrage(ctx)
            app.state.receptions = {}
            app.state.limite_depots = anyio.CapacityLimiter(2)
            yield

    app = FastAPI(title="Registre FORENSIC-X", lifespan=cycle, docs_url=None, redoc_url=None,
                  openapi_url=None)  # fmt: skip
    app.include_router(api)
    app.include_router(interne)
    app.add_exception_handler(ErreurRegistre, _refuser)
    app.add_exception_handler(ClientDisconnect, _interrompu)
    return app


def contexte_environnement() -> Contexte:
    e = os.environ
    return Contexte(
        pool=ConnectionPool(
            e["FORENSICX_BASE"], min_size=1, max_size=10, open=False, kwargs={"autocommit": True}
        ),
        coffre=CoffreFichiers(
            Path(e["FORENSICX_COFFRE"]), cles.lire_cle_coffre(Path(e["FORENSICX_CLE_COFFRE"]))
        ),
        verificateur=Verificateur.depuis_keycloak(
            e["FORENSICX_EMETTEUR"], e["FORENSICX_CLES_EMETTEUR"]
        ),
        copies=Path(e["FORENSICX_COPIES"]),
        scelles=Path(e["FORENSICX_SCELLES"]),
        cle_scelle=cles.lire_cle_scelle(Path(e["FORENSICX_CLE_SCELLE"])),
        secret_noyau=Path(e["FORENSICX_SECRET_NOYAU"]).read_text().strip(),
        secret_administration=Path(e["FORENSICX_SECRET_ADMINISTRATION"]).read_text().strip(),
    )


def application() -> FastAPI:
    """Point d'entrée : uvicorn --factory forensicx_registre.api:application"""
    return creer_application(contexte_environnement)
