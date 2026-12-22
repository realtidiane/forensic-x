"""API du noyau. Chaque route demande d'abord au registre si la personne a accès à l'affaire."""

import logging
import os
import threading
from collections.abc import Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

import httpx2
import psycopg
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, StringConstraints

from .registre import Refus, Registre
from .suivi import Suivi

SCHEMA = Path(__file__).with_name("schema.sql")
PAR_PAGE = 200
COLONNES = (
    "id, preuve_id, copie_id, outil, motif, demandee_le, etat, message, finie_le, version,"
    " sha256_manifeste, (SELECT jsonb_object_agg(type, n) FROM (SELECT type, count(*) AS n"
    " FROM noyau.constat c WHERE c.analyse_id = a.id GROUP BY type) t) AS constats"
)


@dataclass(frozen=True)
class Contexte:
    pool: ConnectionPool
    registre: Registre
    analyses: Path


class NouvelleAnalyse(BaseModel):
    copie_id: UUID
    outil: Literal["volatility", "hayabusa"]
    motif: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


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


@api.get("/analyses")
def lister(affaire: UUID, acces: Jeton, ctx: Ctx, conn: Conn) -> list[dict]:
    ctx.registre.verifier_acces(affaire, acces)
    return (
        conn.cursor(row_factory=dict_row)
        .execute(
            f"SELECT {COLONNES} FROM noyau.analyse a WHERE affaire_id = %s"  # noqa: S608
            " ORDER BY demandee_le DESC",
            (affaire,),
        )
        .fetchall()
    )


@api.post("/analyses", status_code=201)
def demander(corps: NouvelleAnalyse, acces: Jeton, ctx: Ctx, conn: Conn) -> dict:
    identifiant = uuid4()
    with conn.transaction():
        # Un second clic attend ici, puis est refusé avant toute inscription au journal.
        conn.execute("LOCK TABLE noyau.analyse IN SHARE ROW EXCLUSIVE MODE")
        if conn.execute(
            "SELECT 1 FROM noyau.analyse WHERE copie_id = %s AND outil = %s AND finie_le IS NULL",
            (corps.copie_id, corps.outil),
        ).fetchone():
            raise HTTPException(409, "Cette copie est déjà en cours d'analyse.")
        e = ctx.registre.demander(corps.copie_id, identifiant, corps.outil, corps.motif, acces)
        conn.execute(
            "INSERT INTO noyau.analyse (id, affaire_id, preuve_id, copie_id, outil, fichier,"
            " sha256, motif) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
            (identifiant, e["affaire_id"], e["preuve_id"], corps.copie_id, corps.outil,
             e["fichier"], e["sha256"], corps.motif),
        )  # fmt: skip
    return {"id": identifiant}


@api.get("/analyses/{analyse_id}/constats")
def constats(
    analyse_id: UUID, type: Literal["processus", "connexion", "systeme", "alerte"],
    acces: Jeton, ctx: Ctx, conn: Conn,
    recherche: Annotated[str, StringConstraints(max_length=200)] = "", page: int = 0,
) -> dict:  # fmt: skip
    ligne = conn.execute(
        "SELECT affaire_id FROM noyau.analyse WHERE id = %s", (analyse_id,)
    ).fetchone()
    if ligne is None:
        raise HTTPException(404, "Introuvable.")
    ctx.registre.verifier_acces(ligne[0], acces)
    # Cherche dans les valeurs seulement : « pid » ne doit pas trouver toutes les lignes.
    filtre = (
        " FROM noyau.constat WHERE analyse_id = %(id)s AND type = %(type)s AND (%(texte)s = ''"
        " OR EXISTS (SELECT FROM jsonb_each_text(donnees) v"
        " WHERE strpos(lower(v.value), lower(%(texte)s)) > 0))"
    )
    champs = {
        "id": analyse_id, "type": type, "texte": recherche.replace("\0", "").strip(),
        "limite": PAR_PAGE, "debut": max(page, 0) * PAR_PAGE,
    }  # fmt: skip
    total = conn.execute(f"SELECT count(*){filtre}", champs).fetchone()[0]
    lignes = conn.cursor(row_factory=dict_row).execute(
        f"SELECT numero, date, type_date, sources, donnees{filtre}"  # noqa: S608
        " ORDER BY numero LIMIT %(limite)s OFFSET %(debut)s",
        champs,
    )
    return {"total": total, "par_page": PAR_PAGE, "constats": lignes.fetchall()}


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
    )


def application() -> FastAPI:
    """Point d'entrée : uvicorn --factory forensicx_noyau.api:application"""
    return creer_application(contexte_environnement)
