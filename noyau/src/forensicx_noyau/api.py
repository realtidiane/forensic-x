"""API du noyau. Chaque route demande d'abord au registre si la personne a accès à l'affaire."""

import hashlib
import hmac
import json
import logging
import os
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

import httpx2
import psycopg
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from pydantic import AwareDatetime, BaseModel, Field, StringConstraints
from starlette.background import BackgroundTask

from . import administration, assistant, export, liens, operations, rapport, redaction
from .assistant import Assistant
from .fournisseurs import MODELES
from .question import traduire
from .registre import Refus, Registre
from .resultats import ResultatInvalide, TypeConstat, lire_manifeste, ouvrir
from .suivi import Suivi

SCHEMA = Path(__file__).with_name("schema.sql")
PAR_PAGE = 200
COLONNES = (
    "id, preuve_id, copie_id, outil, motif, demandee_le, etat, message, finie_le, version,"
    " sha256_manifeste, constats, annulee_le"
)


# Cherche dans les valeurs seulement : « pid » ne doit pas trouver toutes les lignes.
# Le premier test, sur la ligne entière, écarte vite presque tout.
RECHERCHE = (
    "(%(texte)s = '' OR strpos(lower(donnees::text), lower(%(json)s)) > 0 AND EXISTS ("
    "SELECT FROM jsonb_each_text(donnees) v WHERE strpos(lower(v.value), lower(%(texte)s)) > 0))"
)
# Un journal Windows nomme l'ordinateur, une capture réseau l'adresse d'origine.
MACHINE = "coalesce(donnees->>'ordinateur', donnees->>'origine', '')"
GRAVITES = "ARRAY['critical', 'high', 'medium', 'low']"
# Un filtre absent laisse tout passer. Il ne sert que pour les alertes.
FILTRES_ALERTES = (
    "(%(gravite)s::text IS NULL OR donnees->>'gravite' = %(gravite)s)"
    f" AND (%(machine)s::text IS NULL OR {MACHINE} = %(machine)s)"
    " AND (%(regle)s::text IS NULL OR donnees->>'regle' = %(regle)s)"
)
MACHINES_MAX = 1000
CONSTATS_PAR_LIEN = 50
RECENTES_MAX = 60
# Limites du calendrier de Python.
SECONDES_MIN, SECONDES_MAX = -62_135_596_800, 253_402_300_799
# Les journaux que le moteur disque sort d'une image.
# L'archive que le moteur disque a rangée, ce qu'elle contient et le début de son nom de preuve.
JOURNAUX = {
    "windows": ("journaux-windows.zip", "Journaux Windows extraits d'un disque", "extrait"),
    "web": (
        "journaux-web.zip", "Journaux de serveurs web extraits d'un disque", "journaux-web",
    ),
    "fichier": ("fichier-extrait.zip", "Fichier extrait d'un disque", "fichier"),
}  # fmt: skip
# Une date fausse peut toucher les limites du calendrier : la correction ne les dépasse pas.
DATE_CORRIGEE = (
    "CASE WHEN h.avance IS NULL THEN date ELSE least(greatest(date - make_interval("
    "secs => h.avance), '0001-01-02Z'), '9999-12-30Z') END"
)
DANS_LES_LIENS = (
    "(analyse_id, numero) IN (SELECT * FROM unnest(%(analyses)s::uuid[], %(numeros)s::int[]))"
)
# PostgreSQL refuse le caractère nul.
Motif = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=2000, pattern=r"^[^\x00]*$"),
]
Recherche = Annotated[str, StringConstraints(max_length=200)]
Filtre = Annotated[str, StringConstraints(max_length=2000)] | None
Outil = Literal[
    "volatility", "hayabusa", "plaso", "zeek", "suricata", "sleuthkit", "web", "programme"
]


def _page(recherche: str, page: int) -> dict:
    texte = recherche.replace("\0", "").strip()
    return {
        "texte": texte, "json": json.dumps(texte, ensure_ascii=False)[1:-1],
        "limite": PAR_PAGE, "decalage": min(max(page, 0), 1_000_000) * PAR_PAGE,
    }  # fmt: skip


@dataclass(frozen=True)
class Contexte:
    pool: ConnectionPool
    registre: Registre
    analyses: Path
    secret_administration: str
    # Absent, sauf si « gerer.py activer-ia » l'a demandé.
    assistant: Assistant | None = None


class NouvelleAnalyse(BaseModel):
    copie_id: UUID
    outil: Outil
    motif: Motif


def contexte(request: Request) -> Contexte:
    return request.app.state.contexte


Ctx = Annotated[Contexte, Depends(contexte)]


def connexion(ctx: Ctx) -> Iterator[psycopg.Connection]:
    with ctx.pool.connection() as conn:
        yield conn


def jeton(authorization: Annotated[str, Header()] = "") -> str:
    if not authorization:
        raise HTTPException(401, "Connexion requise.", {"WWW-Authenticate": "Bearer"})
    return authorization


Conn = Annotated[psycopg.Connection, Depends(connexion)]
Jeton = Annotated[str, Depends(jeton)]

sante = APIRouter()
api = APIRouter(prefix="/api")


@sante.get("/sante")
def etat_du_service(conn: Conn) -> dict:
    conn.execute("SELECT 1 FROM noyau.analyse LIMIT 1")
    return {"etat": "ok"}


# Hors de /api : la passerelle ne publie pas cette route.
@sante.get("/interne/administration/etat")
def etat_des_moteurs(
    ctx: Ctx, conn: Conn, x_forensicx_secret: Annotated[str, Header()] = ""
) -> dict:
    """Des nombres et des dates seulement : ni affaire, ni preuve, ni motif."""
    if not hmac.compare_digest(x_forensicx_secret.encode(), ctx.secret_administration.encode()):
        raise HTTPException(401, "Service inconnu.")
    return administration.etat(conn, ctx.analyses)


@api.get("/analyses")
def lister(affaire: UUID, acces: Jeton, ctx: Ctx, conn: Conn) -> list[dict]:
    ctx.registre.verifier_acces(affaire, acces)
    return (
        conn.cursor(row_factory=dict_row)
        .execute(
            f"SELECT {COLONNES} FROM noyau.analyse WHERE affaire_id = %s"  # noqa: S608
            " ORDER BY demandee_le DESC",
            (affaire,),
        )
        .fetchall()
    )


@api.get("/analyses/activite")
def activite(acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    """L'état des analyses dans toutes les affaires de la personne, pour le tableau de bord.

    Seule compte la dernière demande de chaque analyse : un échec repris n'est plus à signaler,
    et des alertes relues deux fois ne sont pas doublées."""
    affaires = [UUID(a["id"]) for a in ctx.registre.lister_affaires(acces)]
    curseur = conn.cursor(row_factory=dict_row)
    return {
        "affaires": curseur.execute(
            "WITH derniere AS (SELECT DISTINCT ON (preuve_id, outil, precisions) *"
            "   FROM noyau.analyse WHERE affaire_id = ANY(%s) AND etat <> 'annulee'"
            "   ORDER BY preuve_id, outil, precisions, demandee_le DESC),"
            " alerte AS (SELECT affaire_id, jsonb_object_agg(gravite, nombre) AS alertes FROM ("
            "   SELECT affaire_id, key AS gravite, sum(value::int) AS nombre"
            "   FROM derniere, jsonb_each_text(gravites) GROUP BY 1, 2) t GROUP BY 1)"
            " SELECT affaire_id, count(*) AS analyses,"
            " count(*) FILTER (WHERE finie_le IS NULL) AS en_cours,"
            " count(*) FILTER (WHERE etat = 'echouee') AS echouees,"
            # Zéro alerte ne rassure que si un moteur en a cherché.
            " count(*) FILTER (WHERE outil IN ('hayabusa', 'suricata')"
            "   AND etat IN ('terminee', 'partielle')) AS cherchees,"
            " coalesce(sum((SELECT sum(value::int) FROM jsonb_each_text(constats))), 0)::bigint"
            "   AS constats,"
            " coalesce(alertes, '{}') AS alertes, max(coalesce(finie_le, demandee_le)) AS derniere"
            " FROM derniere LEFT JOIN alerte USING (affaire_id) GROUP BY affaire_id, alertes",
            (affaires,),
        ).fetchall(),
        "recentes": curseur.execute(
            "SELECT id, affaire_id, preuve_id, outil, etat, message, demandee_le, finie_le,"
            " annulee_le, constats, gravites FROM noyau.analyse WHERE affaire_id = ANY(%s)"
            " ORDER BY finie_le IS NOT NULL, coalesce(finie_le, demandee_le) DESC LIMIT %s",
            (affaires, RECENTES_MAX),
        ).fetchall(),
    }


@api.get("/analyses/operations")
def lister_operations(acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    """Le travail des moteurs ces derniers jours, dans les affaires de la personne."""
    affaires = [UUID(a["id"]) for a in ctx.registre.lister_affaires(acces)]
    return operations.lister(conn, ctx.analyses, affaires)


@api.post("/analyses", status_code=201)
def demander(corps: NouvelleAnalyse, acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    return _demander(corps.copie_id, corps.outil, corps.motif, acces, ctx, conn)


class FichierVoulu(BaseModel):
    numero: Annotated[int, Field(ge=1, le=2**31 - 1)]
    motif: Motif


@api.post("/analyses/{analyse_id}/fichiers", status_code=201)
def extraire_fichier(
    analyse_id: UUID, corps: FichierVoulu, acces: Jeton, ctx: Ctx, conn: Conn
) -> dict:
    """Demande au moteur disque de sortir un fichier qu'il a listé, depuis la même copie."""
    _verifier_analyse(analyse_id, acces, ctx, conn)
    ligne = conn.execute(
        "SELECT a.copie_id, c.donnees FROM noyau.analyse a JOIN noyau.constat c"
        " ON c.analyse_id = a.id WHERE a.id = %s AND a.outil = 'sleuthkit' AND c.numero = %s"
        " AND c.type = 'fichier_disque'",
        (analyse_id, corps.numero),
    ).fetchone()
    if ligne is None:
        raise HTTPException(404, "Ce fichier n'est pas dans la liste de ce disque.")
    copie_id, d = ligne
    if d["nature"] != "fichier" or not d["octets"]:
        raise HTTPException(409, "Seul un fichier qui a un contenu peut être extrait.")
    if d["entree_reutilisee"]:
        raise HTTPException(
            409, "La place de ce fichier effacé a resservi : son contenu est celui d'un autre."
        )
    champs = ("chemin", "entree", "partition", "octets", "efface")
    return _demander(
        copie_id, "extraction", corps.motif, acces, ctx, conn, {nom: d[nom] for nom in champs}
    )


def _demander(
    copie_id: UUID, outil: str, motif: str, acces: str, ctx: Contexte, conn,
    precisions: dict | None = None,
) -> dict:  # fmt: skip
    identifiant = uuid4()
    with conn.transaction():
        # Un second clic attend ici, puis est refusé avant toute inscription au journal.
        conn.execute("LOCK TABLE noyau.analyse IN SHARE ROW EXCLUSIVE MODE")
        if conn.execute(
            "SELECT 1 FROM noyau.analyse WHERE copie_id = %s AND outil = %s AND finie_le IS NULL",
            (copie_id, outil),
        ).fetchone():
            raise HTTPException(409, "Cette copie est déjà en cours d'analyse.")
        e = ctx.registre.demander(
            copie_id, identifiant, outil, motif, acces,
            objet=precisions["chemin"][:1000] if precisions else None,
        )  # fmt: skip
        conn.execute(
            "INSERT INTO noyau.analyse (id, affaire_id, preuve_id, copie_id, outil, fichier,"
            " sha256, motif, precisions) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (identifiant, e["affaire_id"], e["preuve_id"], copie_id, outil,
             e["fichier"], e["sha256"], motif, Jsonb(precisions) if precisions else None),
        )  # fmt: skip
    return {"id": identifiant}


class AvecMotif(BaseModel):
    motif: Motif


class Versement(AvecMotif):
    genre: Literal["windows", "web", "fichier"] = "windows"


@api.post("/analyses/{analyse_id}/annulation", status_code=204)
def annuler(analyse_id: UUID, corps: AvecMotif, acces: Jeton, ctx: Ctx, conn: Conn) -> None:
    _verifier_analyse(analyse_id, acces, ctx, conn)
    with conn.transaction():
        # Le suivi attend ici pour conclure : l'analyse ne peut pas finir entre les deux.
        finie, annulee = conn.execute(
            "SELECT finie_le, annulee_le FROM noyau.analyse WHERE id = %s FOR UPDATE",
            (analyse_id,),
        ).fetchone()
        if finie:
            raise HTTPException(409, "Cette analyse est déjà finie.")
        if annulee:
            raise HTTPException(409, "L'annulation est déjà demandée.")
        # Le registre vérifie le rôle et inscrit la demande avant tout arrêt.
        ctx.registre.annuler(analyse_id, corps.motif, acces)
        conn.execute("UPDATE noyau.analyse SET annulee_le = now() WHERE id = %s", (analyse_id,))


def _verifier_analyse(analyse_id: UUID, acces: str, ctx: Contexte, conn) -> None:
    ligne = conn.execute(
        "SELECT affaire_id FROM noyau.analyse WHERE id = %s", (analyse_id,)
    ).fetchone()
    if ligne is None:
        raise HTTPException(404, "Introuvable.")
    ctx.registre.verifier_acces(ligne[0], acces)


@api.post("/analyses/{analyse_id}/journaux", status_code=201)
def verser_journaux(analyse_id: UUID, corps: Versement, acces: Jeton, ctx: Ctx, conn: Conn):
    """Dépose comme preuve les journaux ou le fichier sortis d'une image, pour les analyser."""
    _verifier_analyse(analyse_id, acces, ctx, conn)
    archive_attendue, nature, prefixe = JOURNAUX[corps.genre]
    chemin = f"bruts/{archive_attendue}"
    outil, attendue, precisions = conn.execute(
        "SELECT outil, sha256_manifeste, precisions FROM noyau.analyse WHERE id = %s", (analyse_id,)
    ).fetchone()
    if precisions:
        nature = f"{nature} : {precisions['chemin'][-300:]}"
    racine = ctx.analyses / outil / "resultats"
    lu = lire_manifeste(racine, str(analyse_id)) if attendue else None
    if lu is None or chemin not in lu[0].sha256_sorties:
        raise HTTPException(404, "Cette analyse n'a sorti aucun fichier de cette sorte.")
    if lu[1] != attendue:
        raise ResultatInvalide("Le manifeste a changé depuis son inscription au journal.")
    archive = ouvrir(racine, str(analyse_id), "bruts", archive_attendue)
    if archive is None:
        raise ResultatInvalide("L'archive extraite a disparu.")
    with archive as f:
        # Le registre compare l'empreinte reçue à celle du manifeste.
        return ctx.registre.deposer_extrait(
            analyse_id, f, os.fstat(f.fileno()).st_size, acces, motif=corps.motif,
            nature=nature,
            prefixe=prefixe, sha256=lu[0].sha256_sorties[chemin],
        )  # fmt: skip


@api.get("/analyses/{analyse_id}/constats")
def constats(
    analyse_id: UUID, type: TypeConstat,
    acces: Jeton, ctx: Ctx, conn: Conn,
    recherche: Recherche = "", page: int = 0,
    gravite: Filtre = None, machine: Filtre = None, regle: Filtre = None,
) -> dict:  # fmt: skip
    _verifier_analyse(analyse_id, acces, ctx, conn)
    filtre = (
        " FROM noyau.constat WHERE analyse_id = %(id)s AND type = %(type)s"
        f" AND {FILTRES_ALERTES} AND {RECHERCHE}"
    )
    champs = {"id": analyse_id, "type": type, "gravite": gravite, "machine": machine}
    champs |= {"regle": regle} | _page(recherche, page)
    total = conn.execute(f"SELECT count(*){filtre}", champs).fetchone()[0]
    lignes = conn.cursor(row_factory=dict_row).execute(
        f"SELECT numero, date, type_date, sources, donnees{filtre}"  # noqa: S608
        " ORDER BY numero LIMIT %(limite)s OFFSET %(decalage)s",
        champs,
    )
    return {"total": total, "par_page": PAR_PAGE, "constats": lignes.fetchall()}


@api.get("/analyses/{analyse_id}/alertes")
def resumer_alertes(
    analyse_id: UUID, acces: Jeton, ctx: Ctx, conn: Conn,
    recherche: Recherche = "", gravite: Filtre = None, machine: Filtre = None,
) -> dict:  # fmt: skip
    """Nombre d'alertes par gravité, par machine et par règle. Aucune n'est écartée : les totaux
    par gravité et par machine comptent toute l'analyse, ceux des règles suivent les filtres."""
    _verifier_analyse(analyse_id, acces, ctx, conn)
    alertes = " FROM noyau.constat WHERE analyse_id = %(id)s AND type = 'alerte'"
    champs = {"id": analyse_id, "gravite": gravite, "machine": machine, "regle": None}
    champs |= _page(recherche, 0) | {"machines_max": MACHINES_MAX}
    ordre = f"array_position({GRAVITES}, donnees->>'gravite')"
    lignes = conn.cursor(row_factory=dict_row)
    return {
        "gravites": lignes.execute(
            f"SELECT donnees->>'gravite' AS gravite, count(*) AS nombre{alertes}"
            f" GROUP BY 1, {ordre} ORDER BY {ordre}",
            champs,
        ).fetchall(),
        "machines": lignes.execute(
            f"SELECT {MACHINE} AS machine, count(*) AS nombre{alertes}"
            " GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT %(machines_max)s",
            champs,
        ).fetchall(),
        "regles": lignes.execute(
            "SELECT donnees->>'regle' AS regle, donnees->>'gravite' AS gravite,"
            " count(*) AS nombre, min(date) AS premiere, max(date) AS derniere,"
            f" count(DISTINCT {MACHINE}) AS machines"
            f"{alertes} AND {FILTRES_ALERTES} AND {RECHERCHE}"
            f" GROUP BY 1, 2, {ordre} ORDER BY {ordre}, nombre DESC, regle",
            champs,
        ).fetchall(),
    }


@dataclass(frozen=True)
class FiltreDates:
    """Les choix de la chronologie, communs au tableau et à la bande de temps."""

    affaire: UUID
    debut: AwareDatetime | None = None
    fin: AwareDatetime | None = None
    outil: Outil | None = None
    recherche: Recherche = ""
    incident: bool = False


Dates = Annotated[FiltreDates, Depends()]


def _filtrer_constats(
    f: FiltreDates, acces: str, ctx: Contexte, conn, types: list[str] | None = None
) -> tuple[str, str, dict]:
    """La date corrigée, la fin de la requête et ses valeurs. Sans `types`, seulement les constats
    datés ; avec une liste, même vide, ceux qui n'ont pas de date aussi."""
    if f.incident:
        fiche, journal = ctx.registre.lire_affaire(f.affaire, acces)
        choisis = [
            x for x in liens.rapprocher(conn, fiche, journal)
            if x["avis"] and x["avis"]["decision"] == "confirme"
        ]  # fmt: skip
    else:
        fiche, choisis = ctx.registre.verifier_acces(f.affaire, acces), []
    avances = {p["id"]: p["avance_s"] for p in fiche["preuves"] if p.get("avance_s")}
    # Sans correction, la base suit son index au lieu de tout trier.
    corrigee = DATE_CORRIGEE if avances else "date"
    conditions = (
        "a.affaire_id = %(affaire)s"  # noqa: S608
        f"{' AND date IS NOT NULL' if types is None else ''}"
        f"{' AND type = ANY(%(types)s)' if types else ''}"
        " AND a.id IN (SELECT DISTINCT ON (preuve_id, outil) id FROM noyau.analyse"
        "   WHERE affaire_id = %(affaire)s AND etat IN ('terminee', 'partielle')"
        "   ORDER BY preuve_id, outil, finie_le DESC)"
        " AND (%(outil)s::text IS NULL OR outil = %(outil)s)"
        f" AND (%(debut)s::timestamptz IS NULL OR {corrigee} >= %(debut)s)"
        f" AND (%(fin)s::timestamptz IS NULL OR {corrigee} < %(fin)s)"
    )
    if f.incident:
        conditions += f" AND {DANS_LES_LIENS}"
    filtre = (
        " FROM noyau.constat JOIN noyau.analyse a ON a.id = analyse_id"
        " LEFT JOIN unnest(%(preuves)s::uuid[], %(avances)s::bigint[]) AS h (preuve, avance)"
        " ON h.preuve = a.preuve_id"
        f" WHERE {conditions} AND {RECHERCHE}"
    )
    champs = {"affaire": f.affaire, "outil": f.outil, "debut": f.debut, "fin": f.fin}
    champs |= {"types": types}
    champs |= _page(f.recherche, 0)
    champs |= {"preuves": list(avances), "avances": list(avances.values())}
    champs |= dict(zip(("analyses", "numeros"), liens.constats_des_liens(choisis), strict=True))
    return corrigee, filtre, champs


@api.get("/chronologie")
def chronologie(f: Dates, acces: Jeton, ctx: Ctx, conn: Conn, page: int = 0) -> dict:
    """Les constats datés de toutes les analyses d'une affaire, du plus ancien au plus récent.

    `date` tient compte de l'horloge déclarée pour chaque preuve, `date_origine` jamais.
    `incident` ne garde que les constats des liens confirmés."""
    corrigee, filtre, champs = _filtrer_constats(f, acces, ctx, conn)
    champs |= _page(f.recherche, page)
    total, premier, dernier = conn.execute(
        f"SELECT count(*), min({corrigee}), max({corrigee}){filtre}", champs
    ).fetchone()
    lignes = conn.cursor(row_factory=dict_row).execute(
        f"SELECT analyse_id, preuve_id, outil, numero, type, {corrigee} AS date,"  # noqa: S608
        " date AS date_origine, type_date, sources, donnees"
        f"{filtre} ORDER BY {corrigee}, analyse_id, numero LIMIT %(limite)s OFFSET %(decalage)s",
        champs,
    )
    return {
        "total": total, "premier": premier, "dernier": dernier, "par_page": PAR_PAGE,
        "constats": lignes.fetchall(),
    }  # fmt: skip


@api.get("/chronologie/densite")
def densite(
    f: Dates, acces: Jeton, ctx: Ctx, conn: Conn,
    tranches: Annotated[int, Query(ge=10, le=400)] = 160, tout: bool = False,
) -> dict:  # fmt: skip
    """Combien de constats par tranche de temps et par outil, pour dessiner la bande de temps.

    Quelques dates aberrantes (1601, 2099) écraseraient tout le reste. Sans dates choisies, la
    période rendue est celle de 98 % des constats si elle est bien plus courte ; `hors` compte
    ceux qui n'y sont pas et `tout` rend la période entière."""
    corrigee, filtre, champs = _filtrer_constats(f, acces, ctx, conn)
    secondes = f"extract(epoch FROM {corrigee})::float8"
    total, premier, dernier, bornes = conn.execute(
        f"SELECT count(*), min({secondes}), max({secondes}),"  # noqa: S608
        f" percentile_disc(ARRAY[0.01, 0.99]) WITHIN GROUP (ORDER BY {secondes}){filtre}",
        champs,
    ).fetchone()
    if not total:
        return {"total": 0, "hors": 0, "debut": None, "fin": None, "sources": []}
    bas, haut = premier, dernier
    if not (tout or f.debut or f.fin) and (bornes[1] - bornes[0]) * 2 < dernier - premier:
        marge = max((bornes[1] - bornes[0]) * 0.03, 60)
        bas, haut = max(bornes[0] - marge, premier), min(bornes[1] + marge, dernier)
    if f.debut:
        bas = f.debut.timestamp()
    if f.fin:
        haut = f.fin.timestamp()
    if haut - bas < 1:
        bas, haut = bas - 30, haut + 30
    bas, haut = max(bas, SECONDES_MIN), min(haut, SECONDES_MAX)
    sources: dict[str, dict] = {}
    for outil, tranche, nombre, graves in conn.execute(
        f"SELECT outil, least(width_bucket({secondes}, %(bas)s::float8, %(haut)s::float8,"  # noqa: S608
        " %(tranches)s), %(tranches)s), count(*), count(*) FILTER (WHERE type = 'alerte'"
        f" AND donnees->>'gravite' IN ('critical', 'high')){filtre}"
        f" AND {secondes} BETWEEN %(bas)s AND %(haut)s GROUP BY 1, 2",
        champs | {"bas": bas, "haut": haut, "tranches": tranches},
    ):
        s = sources.setdefault(
            outil, {"outil": outil, "nombres": [0] * tranches, "graves": [0] * tranches}
        )
        s["nombres"][tranche - 1], s["graves"][tranche - 1] = nombre, graves
    return {
        "total": total,
        "hors": total - sum(sum(s["nombres"]) for s in sources.values()),
        "debut": datetime.fromtimestamp(bas, UTC), "fin": datetime.fromtimestamp(haut, UTC),
        "sources": sorted(sources.values(), key=lambda s: s["outil"]),
    }  # fmt: skip


@api.get("/recherche")
def rechercher(
    f: Dates, acces: Jeton, ctx: Ctx, conn: Conn,
    type: Annotated[list[TypeConstat], Query(max_length=40)] = [],  # noqa: B006
    page: int = 0,
) -> dict:  # fmt: skip
    """Les constats de toutes les analyses d'une affaire, datés ou non, filtrés par type."""
    corrigee, filtre, champs = _filtrer_constats(f, acces, ctx, conn, type)
    champs |= _page(f.recherche, page)
    total = conn.execute(f"SELECT count(*){filtre}", champs).fetchone()[0]
    lignes = conn.cursor(row_factory=dict_row).execute(
        f"SELECT analyse_id, preuve_id, outil, numero, type, {corrigee} AS date,"  # noqa: S608
        " date AS date_origine, type_date, sources, donnees"
        f"{filtre} ORDER BY {corrigee}, analyse_id, numero LIMIT %(limite)s OFFSET %(decalage)s",
        champs,
    )
    return {"total": total, "par_page": PAR_PAGE, "constats": lignes.fetchall()}


class Question(BaseModel):
    affaire_id: UUID
    question: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True, min_length=3, max_length=300, pattern=r"^[^\x00]*$"
        ),
    ]


@api.post("/question")
def interpreter(corps: Question, acces: Jeton, ctx: Ctx) -> dict:
    """Propose une recherche pour une question. Rien n'est cherché ni inscrit : l'analyste relit
    d'abord."""
    ctx.registre.verifier_acces(corps.affaire_id, acces)
    return traduire(corps.question)


GenreLien = Literal["adresse", "domaine", "programme", "empreinte", "compte", "machine"]
Avis = Literal["confirme", "rejete", "aucun"]


@api.get("/liens")
def lister_liens(
    affaire: UUID, acces: Jeton, ctx: Ctx, conn: Conn,
    genre: GenreLien | None = None, avis: Avis | None = None,
    recherche: Recherche = "", tous: bool = False, page: int = 0,
) -> dict:  # fmt: skip
    """Les liens proposés entre les preuves ; `tous` y ajoute les simples éléments communs.

    Un lien qui a reçu un avis est toujours montré."""
    fiche, journal = ctx.registre.lire_affaire(affaire, acces)
    trouves = liens.rapprocher(conn, fiche, journal)
    texte = recherche.strip().lower()
    vus = [
        x for x in trouves
        if (tous or x["propose"] or x["avis"])
        and (genre is None or x["genre"] == genre)
        and (avis is None or (x["avis"]["decision"] if x["avis"] else "aucun") == avis)
        and texte in x["valeur"].lower()
    ]  # fmt: skip
    debut = max(page, 0) * PAR_PAGE
    return {
        "a_relever": liens.a_relever(conn, affaire),
        "proposes": sum(x["propose"] for x in trouves), "communs": len(trouves),
        "confirmes": sum(bool(x["avis"]) and x["avis"]["decision"] == "confirme" for x in trouves),
        "total": len(vus), "par_page": PAR_PAGE,
        "liens": [
            x | {"sources": [{k: v for k, v in s.items() if k != "numeros"} for s in x["sources"]]}
            for x in vus[debut : debut + PAR_PAGE]
        ],
    }  # fmt: skip


def _trouver_lien(conn, fiche: dict, journal: list[dict], genre: str, valeur: str) -> dict:
    for x in liens.rapprocher(conn, fiche, journal):
        if (x["genre"], x["valeur"]) == (genre, valeur):
            return x
    raise HTTPException(404, "Ce lien n'existe plus : une analyse a changé. Rechargez les liens.")


@api.get("/liens/constats")
def constats_du_lien(
    affaire: UUID, genre: GenreLien, valeur: Filtre, acces: Jeton, ctx: Ctx, conn: Conn
) -> list[dict]:
    """Les premiers constats de chaque source d'un lien, ceux qui l'appuient d'abord."""
    fiche, journal = ctx.registre.lire_affaire(affaire, acces)
    lien = _trouver_lien(conn, fiche, journal, genre, valeur or "")
    avances = {p["id"]: p["avance_s"] for p in fiche["preuves"] if p.get("avance_s")}
    vus = []
    for source in lien["sources"]:
        avance = avances.get(str(source["preuve_id"]))
        vus += conn.cursor(row_factory=dict_row).execute(
            f"SELECT analyse_id, %(preuve)s::uuid AS preuve_id, %(outil)s AS outil, numero, type,"  # noqa: S608
            f" {DATE_CORRIGEE} AS date, date AS date_origine, type_date, sources, donnees"
            " FROM noyau.constat, (SELECT %(avance)s::bigint AS avance) h"
            " WHERE analyse_id = %(analyse)s AND numero = ANY(%(numeros)s) ORDER BY 6, numero",
            {"preuve": source["preuve_id"], "outil": source["outil"], "avance": avance,
             "analyse": source["analyse_id"], "numeros": source["numeros"][:CONSTATS_PAR_LIEN]},
        ).fetchall()  # fmt: skip
    return vus


class NouvelAvis(BaseModel):
    affaire_id: UUID
    genre: GenreLien
    valeur: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    sha256: Annotated[str, StringConstraints(pattern="^[0-9a-f]{64}$")]
    decision: Literal["confirme", "rejete"]
    motif: Motif


@api.post("/liens/avis", status_code=204)
def donner_avis(corps: NouvelAvis, acces: Jeton, ctx: Ctx, conn: Conn) -> None:
    fiche, journal = ctx.registre.lire_affaire(corps.affaire_id, acces)
    lien = _trouver_lien(conn, fiche, journal, corps.genre, corps.valeur)
    if lien["sha256"] != corps.sha256:
        raise HTTPException(409, "Ce lien vient de changer. Relisez-le avant de donner un avis.")
    ctx.registre.inscrire_avis(
        corps.affaire_id, corps.model_dump(mode="json", exclude={"affaire_id"}), acces
    )


class ConstatCite(BaseModel):
    analyse_id: UUID
    numero: Annotated[int, Field(ge=1, le=2_000_000_000)]


@api.get("/rapport")
def lire_rapport(affaire: UUID, acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    fiche, journal = ctx.registre.lire_affaire(affaire, acces)
    valides = conn.cursor(row_factory=dict_row).execute(
        "SELECT id, numero, valide_le, sha256 FROM noyau.rapport WHERE affaire_id = %s"
        " ORDER BY numero DESC",
        (affaire,),
    )
    return {"phrases": rapport.etablir(conn, fiche, journal), "valides": valides.fetchall()}


class Citations(BaseModel):
    affaire_id: UUID
    constats: Annotated[list[ConstatCite], Field(min_length=1, max_length=20)]


def _citer(conn, fiche: dict, constats: list[ConstatCite]) -> list[dict]:
    """Les constats demandés, dans cet ordre. Le même cité deux fois ne compte qu'une fois."""
    cites = [{"analyse_id": str(a), "numero": n} for a, n in
             dict.fromkeys((c.analyse_id, c.numero) for c in constats)]  # fmt: skip
    trouves = rapport.lire_constats(conn, fiche, cites)
    if len(trouves) != len(cites):
        raise HTTPException(409, "Un constat cité n'existe plus dans cette affaire.")
    return [trouves[rapport.cle(c)] for c in cites]


@api.post("/rapport/proposition")
def proposer_phrase(corps: Citations, acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    """Ce que disent les constats, écrit par des règles fixes. Rien n'est gardé."""
    fiche = ctx.registre.verifier_acces(corps.affaire_id, acces)
    noms = {p["id"]: p["nom"] for p in fiche["preuves"]}
    lus = _citer(conn, fiche, corps.constats)
    phrases = (redaction.decrire(c, noms.get(str(c["preuve_id"]), "")) for c in lus)
    return {"texte": " ".join(filter(None, phrases))}


class NouvellePhrase(Citations):
    nature: Literal["fait", "interpretation"]
    texte: Motif
    # La proposition de l'IA dont la phrase est partie, même corrigée ensuite.
    envoi_id: UUID | None = None


@api.post("/rapport/phrases", status_code=201)
def ajouter_phrase(corps: NouvellePhrase, acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    fiche = ctx.registre.verifier_acces(corps.affaire_id, acces)
    lus = _citer(conn, fiche, corps.constats)
    identifiant = uuid4()
    if (
        corps.envoi_id
        and not conn.execute(
            "SELECT 1 FROM noyau.envoi_ia WHERE id = %s AND affaire_id = %s",
            (corps.envoi_id, corps.affaire_id),
        ).fetchone()
    ):
        raise HTTPException(404, "Cette proposition n'existe pas dans l'affaire.")
    ctx.registre.ajouter_phrase(corps.affaire_id, {
        "phrase_id": str(identifiant), "nature": corps.nature, "texte": corps.texte,
        "constats": [{"analyse_id": str(c["analyse_id"]), "numero": c["numero"]} for c in lus],
        "sha256": rapport.empreinte(lus),
        "envoi_id": corps.envoi_id and str(corps.envoi_id),
    }, acces)  # fmt: skip
    return {"id": identifiant}


@api.get("/assistant")
def etat_de_l_assistant(affaire: UUID, acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    fiche, journal = ctx.registre.lire_affaire(affaire, acces)
    a = ctx.assistant
    if a is None:
        return {"installe": False}
    return {
        "installe": True, "modele": a.modele.nom, "fournisseur": a.modele.fournisseur.nom,
        "editeur": a.modele.fournisseur.editeur, "essai": fiche.get("essai") is True,
        "autorise": assistant.autorise(fiche, journal),
        "depense": assistant.depense(conn), "plafond": a.plafond,
        "constats_max": assistant.CONSTATS_MAX,
    }  # fmt: skip


class Selection(BaseModel):
    affaire_id: UUID
    constats: Annotated[list[ConstatCite], Field(min_length=1, max_length=assistant.CONSTATS_MAX)]


def _preparer_resume(
    corps: Selection, acces: str, ctx: Contexte
) -> tuple[Assistant, dict, bytes, str, dict]:
    fiche, journal = ctx.registre.lire_affaire(corps.affaire_id, acces)
    if ctx.assistant is None:
        raise HTTPException(404, "L'assistant n'est pas installé.")
    if fiche.get("essai") is not True:
        raise HTTPException(403, "L'IA est réservée aux affaires ouvertes comme essais.")
    if not assistant.autorise(fiche, journal):
        raise HTTPException(403, "Le responsable n'a pas autorisé l'IA pour cette affaire.")
    with ctx.pool.connection() as conn:
        lus = _citer(conn, fiche, corps.constats)
    demande, texte, numeros = assistant.preparer(ctx.assistant.modele, lus)
    if not numeros:
        raise HTTPException(400, "Ces constats ne se mettent pas en phrases.")
    return ctx.assistant, fiche, demande, texte, numeros


@api.post("/assistant/apercu")
def montrer_l_envoi(corps: Selection, acces: Jeton, ctx: Ctx) -> dict:
    """Ce qui partirait, mot pour mot. Rien ne part."""
    a, _, demande, texte, _ = _preparer_resume(corps, acces, ctx)
    return {
        "texte": texte,
        "sha256": assistant.empreinte(demande, a.modele),
        "modele": a.modele.nom,
    }


class Envoi(Selection):
    # Ce que la personne a vu : un autre texte ne part pas.
    sha256: Annotated[str, StringConstraints(pattern="^[0-9a-f]{64}$")]


@api.post("/assistant/resume")
def resumer(corps: Envoi, acces: Jeton, ctx: Ctx) -> dict:
    a, fiche, demande, _, numeros = _preparer_resume(corps, acces, ctx)
    if assistant.empreinte(demande, a.modele) != corps.sha256:
        raise HTTPException(409, "Un constat vient de changer. Relisez le texte avant l'envoi.")
    envoi = uuid4()
    # Aucune connexion à la base n'est retenue pendant l'attente.
    with ctx.pool.connection() as conn:
        if not assistant.reserver(conn, a, envoi, corps.affaire_id, demande):
            raise HTTPException(
                409, "Le plafond de dépense du mois est atteint : rien n'est parti."
            )
    try:
        ctx.registre.inscrire_envoi(corps.affaire_id, {
            "envoi_id": str(envoi), "sha256": corps.sha256, "modele": a.modele.nom,
            "constats": len(numeros),
        }, acces)  # fmt: skip
    except Refus:
        with ctx.pool.connection() as conn:
            assistant.conclure(conn, envoi, "Refusé par le registre : rien n'est parti.", 0)
        raise
    reponse, montant = b"", None
    try:
        reponse = assistant.envoyer(a, demande)
        montant = assistant.cout_reel(a.modele, reponse)
        resume = assistant.relire(a.modele, reponse, numeros, fiche["preuves"])
    except assistant.Echec as e:
        with ctx.pool.connection() as conn:
            assistant.conclure(conn, envoi, str(e), montant if e.paye else 0, reponse)
        raise HTTPException(502, str(e)) from e
    with ctx.pool.connection() as conn:
        assistant.conclure(conn, envoi, "", montant, reponse)
    return {"envoi_id": envoi} | resume


class Retrait(BaseModel):
    affaire_id: UUID
    motif: Motif


@api.post("/rapport/phrases/{phrase_id}/retrait", status_code=204)
def retirer_phrase(phrase_id: UUID, corps: Retrait, acces: Jeton, ctx: Ctx) -> None:
    ctx.registre.retirer_phrase(corps.affaire_id, phrase_id, corps.motif, acces)


def _page_html(contenu: bytes, nom: str) -> Response:
    return Response(contenu, media_type="text/html; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="{nom}.html"',
        "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'",
    })  # fmt: skip


@api.get("/rapport/brouillon")
def lire_brouillon(affaire: UUID, acces: Jeton, ctx: Ctx, conn: Conn) -> Response:
    fiche, journal = ctx.registre.lire_affaire(affaire, acces)
    page = rapport.rediger(
        fiche, rapport.etablir(conn, fiche, journal), rapport.lister_analyses(conn, affaire),
        liens.rapprocher(conn, fiche, journal), date=datetime.now(UTC),
        envois_ia=rapport.compter_envois(journal),
    )  # fmt: skip
    return _page_html(page.encode(), f"{export.nom_sur(fiche['reference'])}-brouillon")


@api.post("/rapport/validation", status_code=201)
def valider_rapport(corps: Retrait, acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    """Fige le rapport : son empreinte est au journal avant qu'il soit gardé et remis."""
    personne = ctx.registre.moi(acces)
    with conn.transaction():
        # Deux validations simultanées ne doivent pas porter le même numéro.
        conn.execute("LOCK TABLE noyau.rapport IN SHARE ROW EXCLUSIVE MODE")
        fiche, journal = ctx.registre.lire_affaire(corps.affaire_id, acces)
        phrases = rapport.etablir(conn, fiche, journal)
        if not phrases:
            raise HTTPException(409, "Le rapport ne contient aucune phrase.")
        if any(p["change"] for p in phrases):
            raise HTTPException(409, "Une phrase cite un constat qui a changé. Retirez-la d'abord.")
        analyses = rapport.lister_analyses(conn, corps.affaire_id)
        cites = {c["analyse_id"] for p in phrases for c in p["constats"]}
        for a in analyses:
            if a["id"] in cites:
                export.lire_manifeste_inscrit(ctx.analyses, a)
        (numero,) = conn.execute(
            "SELECT coalesce(max(numero), 0) + 1 FROM noyau.rapport WHERE affaire_id = %s",
            (corps.affaire_id,),
        ).fetchone()
        date = datetime.now(UTC)
        contenu = rapport.rediger(
            fiche, phrases, analyses, liens.rapprocher(conn, fiche, journal), date=date,
            envois_ia=rapport.compter_envois(journal),
            validation={"numero": numero, "nom": personne["nom"], "motif": corps.motif},
        ).encode()  # fmt: skip
        sha256, identifiant = hashlib.sha256(contenu).hexdigest(), uuid4()
        conn.execute(
            "INSERT INTO noyau.rapport VALUES (%s,%s,%s,%s,%s,%s)",
            (identifiant, corps.affaire_id, numero, date, sha256, contenu),
        )
        # Le registre vérifie le rôle. S'il refuse, rien n'est gardé.
        suite = ctx.registre.valider_rapport(corps.affaire_id, sha256, corps.motif, acces)
    return suite | {"id": identifiant, "numero": numero}


@api.get("/rapport/valides/{rapport_id}")
def lire_rapport_valide(rapport_id: UUID, acces: Jeton, ctx: Ctx, conn: Conn) -> Response:
    ligne = conn.execute(
        "SELECT affaire_id, numero, contenu FROM noyau.rapport WHERE id = %s", (rapport_id,)
    ).fetchone()
    if ligne is None:
        raise HTTPException(404, "Introuvable.")
    affaire_id, numero, contenu = ligne
    fiche, journal = ctx.registre.lire_affaire(affaire_id, acces)
    if hashlib.sha256(contenu).hexdigest() not in rapport.empreintes_validees(journal):
        raise HTTPException(409, "Ce rapport ne correspond plus à l'empreinte inscrite au journal.")
    return _page_html(contenu, f"{export.nom_sur(fiche['reference'])}-rapport-{numero}")


class NouvelExport(BaseModel):
    affaire_id: UUID
    motif: Motif


@api.post("/exports")
def exporter(corps: NouvelExport, acces: Jeton, ctx: Ctx, conn: Conn) -> StreamingResponse:
    affaire, journal = ctx.registre.lire_affaire(corps.affaire_id, acces)
    # Sur le disque des analyses et sans nom : le système l'efface même après un arrêt brutal.
    archive = tempfile.TemporaryFile(dir=ctx.analyses)
    try:
        sha256 = export.ecrire(archive, conn, ctx.analyses, affaire, journal)
        taille = archive.seek(0, os.SEEK_END)
        archive.seek(0)
        # Le registre vérifie le rôle et inscrit l'export avant toute remise.
        ctx.registre.inscrire_export(corps.affaire_id, sha256, corps.motif, acces)
    except BaseException:
        archive.close()
        raise
    return StreamingResponse(
        iter(lambda: archive.read(1024 * 1024), b""),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{export.nom_archive(affaire)}"',
            "Content-Length": str(taille),
        },
        background=BackgroundTask(archive.close),
    )


def _transmettre_manifeste(request: Request, erreur: ResultatInvalide) -> JSONResponse:
    return JSONResponse({"detail": str(erreur)}, 409)


def _transmettre_refus(request: Request, refus: Refus) -> JSONResponse:
    return JSONResponse({"detail": refus.detail}, refus.code)


def creer_application(ouvrir: Callable[[], Contexte], *, suivre: bool = True) -> FastAPI:
    @asynccontextmanager
    async def cycle(app: FastAPI):
        ctx = ouvrir()
        with ctx.pool:
            with ctx.pool.connection() as conn:
                conn.execute(SCHEMA.read_text())
            app.state.contexte = ctx
            arret = threading.Event()
            suivi = Suivi(ctx.pool, ctx.registre, ctx.analyses)
            fil = threading.Thread(target=suivi.tourner, args=(arret,), daemon=True)
            if suivre:
                fil.start()
            yield
            arret.set()
            if suivre:
                fil.join(10)

    app = FastAPI(title="Noyau FORENSIC-X", lifespan=cycle, docs_url=None, redoc_url=None,
                  openapi_url=None)  # fmt: skip
    app.include_router(sante)
    app.include_router(api)
    app.add_exception_handler(Refus, _transmettre_refus)
    app.add_exception_handler(ResultatInvalide, _transmettre_manifeste)
    return app


def contexte_environnement() -> Contexte:
    e = os.environ
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    return Contexte(
        pool=ConnectionPool(
            e["FORENSICX_BASE"], min_size=1, max_size=10, open=False, kwargs={"autocommit": True}
        ),
        registre=Registre(
            httpx2.Client(base_url=e["FORENSICX_REGISTRE"], timeout=30, trust_env=False),
            Path(e["FORENSICX_SECRET_NOYAU"]).read_text().strip(),
        ),
        analyses=Path(e["FORENSICX_ANALYSES"]),
        secret_administration=Path(e["FORENSICX_SECRET_ADMINISTRATION"]).read_text().strip(),
        assistant=Assistant(
            httpx2.Client(
                base_url=e["FORENSICX_PASSEUR"], timeout=assistant.DELAI, trust_env=False
            ),
            MODELES[e["FORENSICX_IA_MODELE"]],
            round(float(e["FORENSICX_IA_PLAFOND"]) * 1_000_000),
        )
        if e.get("FORENSICX_IA_MODELE")
        else None,
    )


def application() -> FastAPI:
    """Point d'entrée : uvicorn --factory forensicx_noyau.api:application"""
    return creer_application(contexte_environnement)
