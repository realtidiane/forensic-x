"""Seul service qui joint Internet, et seulement l'IA choisie. Il garde la clé et rien d'autre.

uvicorn --factory forensicx_noyau.passeur:application"""

import logging
import os
from pathlib import Path

import httpx2
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from .fournisseurs import MODELES, Modele

TAILLE_MAX = 200_000
DELAI = 80


def creer(client: httpx2.Client, modele: Modele, cle: str) -> FastAPI:
    app = FastAPI(title="Passeur", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/sante")
    def sante() -> dict:
        return {"etat": "ok"}

    @app.post("/envoyer")
    async def recevoir(request: Request) -> Response:
        demande = await request.body()
        if len(demande) > TAILLE_MAX:
            raise HTTPException(413)
        return await run_in_threadpool(envoyer, demande)

    def envoyer(demande: bytes) -> Response:
        try:
            r = client.post(
                modele.fournisseur.chemin(modele.nom), content=demande,
                headers=modele.fournisseur.entetes(cle) | {"Content-Type": "application/json"},
            )  # fmt: skip
        except httpx2.ConnectError as e:
            raise HTTPException(502) from e
        except httpx2.HTTPError as e:
            raise HTTPException(504) from e
        # Le détail d'une erreur peut répéter la demande ou la clé : seul son code passe.
        return Response(r.content if r.is_success else b"", r.status_code)

    return app


def application() -> FastAPI:
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    e = os.environ
    modele = MODELES[e["FORENSICX_IA_MODELE"]]
    adresse = e.get("FORENSICX_IA_ADRESSE") or modele.fournisseur.adresse
    client = httpx2.Client(base_url=adresse, timeout=DELAI, trust_env=False)
    return creer(client, modele, Path(e["FORENSICX_IA_CLE"]).read_text().strip())
