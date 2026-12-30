"""Rapproche les preuves d'une affaire par leurs éléments communs.

Un lien n'a pas de note : il montre ses points d'appui et ce qui le contredit. L'avis de l'analyste
n'existe que dans le journal du registre.
"""

import hashlib
import json
import re
from datetime import datetime, timedelta
from ipaddress import ip_address
from itertools import combinations
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .elements import (
    ALERTE,
    ATTAQUE_WEB,
    DEGUISE,
    DOCUMENT,
    DOSSIER,
    EFFACE,
    EXAMINE,
    IDENTIFIEE,
    INJECTION,
    INTERNET,
    NOM_COUPE,
    NOMMEE,
    SANS_ELEMENT,
    TELECHARGEMENT,
    TEXTE_CACHE,
    TRANSMIS,
    VERSION,
    relever,
)

# À augmenter quand une règle change : l'avis d'un analyste dit sur quelle version il porte.
VERSION_REGLES = 5
# La même connexion, ports compris, est dans deux preuves.
CONNEXION = "meme_connexion"
# Ce qui suffit à proposer un lien entre deux preuves d'origines différentes. Même une empreinte
# commune en a besoin : deux ordinateurs ont des centaines de programmes de Windows identiques.
SUFFISANTS = {
    "adresse": {INTERNET, ALERTE, CONNEXION, TELECHARGEMENT, ATTAQUE_WEB, EXAMINE},
    "domaine": {ALERTE, TELECHARGEMENT, TEXTE_CACHE},
    "programme": {ALERTE, INTERNET, TELECHARGEMENT, INJECTION, DOSSIER},
    "empreinte": {
        ALERTE, TELECHARGEMENT, INJECTION, DOSSIER, EFFACE, EXAMINE, DOCUMENT, DEGUISE, TRANSMIS,
    },
    "compte": {ALERTE},
    "machine": {IDENTIFIEE},
}  # fmt: skip
GENRES = ("adresse", "domaine", "programme", "empreinte", "compte", "machine")
ELOIGNEES = timedelta(days=1)
COMPTES_COURANTS = {
    "admin", "administrateur", "administrator", "guest", "invité", "user", "utilisateur", "test",
}  # fmt: skip
CONSTATS_PAR_SOURCE = 500
DECISIONS = {"lien_confirme": "confirme", "lien_rejete": "rejete"}

type Cle = tuple[str, str]


def relever_analyse(pool: ConnectionPool, analyse_id: UUID) -> None:
    """Relève les éléments d'une analyse finie. À refaire sans risque après un arrêt."""
    with pool.connection() as lecture, pool.connection() as ecriture:
        with lecture.transaction(), ecriture.transaction():
            ecriture.execute(
                "CREATE TEMP TABLE releve (genre text, valeur text, numero integer,"
                " date timestamptz, appuis text[]) ON COMMIT DROP"
            )
            with (
                lecture.cursor("constats") as constats,
                ecriture.cursor().copy(
                    "COPY releve (genre, valeur, numero, date, appuis) FROM STDIN"
                ) as copie,
            ):
                constats.itersize = 5000
                constats.execute(
                    "SELECT numero, type, date, donnees FROM noyau.constat"
                    " WHERE analyse_id = %s AND type <> ALL(%s)",
                    (analyse_id, list(SANS_ELEMENT)),
                )
                for numero, type_, date, donnees in constats:
                    for (genre, valeur), appuis in relever(type_, donnees).elements.items():
                        copie.write_row((genre, valeur, numero, date, sorted(appuis)))
            ecriture.execute("DELETE FROM noyau.element WHERE analyse_id = %s", (analyse_id,))
            ecriture.execute(
                "INSERT INTO noyau.element (analyse_id, genre, valeur, nombre, premiere, derniere,"
                " appuis, numeros)"
                " SELECT %s, genre, valeur, count(*), min(date), max(date),"
                "  ARRAY(SELECT DISTINCT a FROM unnest(string_to_array("
                "   string_agg(DISTINCT array_to_string(appuis, ','), ','), ',')) a"
                "   WHERE a <> '' ORDER BY a),"
                "  (array_agg(numero ORDER BY appuis = '{}', numero))[1:%s]"
                " FROM releve GROUP BY genre, valeur",
                (analyse_id, CONSTATS_PAR_SOURCE),
            )
            ecriture.execute(
                "UPDATE noyau.analyse SET elements_version = %s WHERE id = %s",
                (VERSION, analyse_id),
            )


# Seule la dernière analyse de chaque preuve par outil compte, comme dans la chronologie.
DERNIERES = (
    "SELECT DISTINCT ON (preuve_id, outil) id, preuve_id, outil, elements_version"
    " FROM noyau.analyse WHERE affaire_id = %(affaire)s AND etat IN ('terminee', 'partielle')"
    " ORDER BY preuve_id, outil, finie_le DESC"
)
# Un nom de processus coupé par Windows est complété si un seul programme de l'affaire convient.
ELEMENTS = f"""
WITH derniere AS ({DERNIERES}),
lu AS (
    SELECT e.*, d.preuve_id, d.outil
    FROM noyau.element e JOIN derniere d ON d.id = e.analyse_id
),
entier AS (
    SELECT left(valeur, {NOM_COUPE}) AS debut, min(valeur) AS valeur
    FROM lu
    WHERE genre = 'programme' AND length(valeur) >= {NOM_COUPE} AND right(valeur, 4) = '.exe'
    GROUP BY 1 HAVING count(DISTINCT valeur) = 1
),
complet AS (
    SELECT lu.analyse_id, lu.preuve_id, lu.outil, lu.nombre, lu.premiere, lu.derniere,
        lu.appuis, lu.numeros, lu.genre = 'programme_coupe' AS coupe,
        CASE lu.genre WHEN 'programme_coupe' THEN 'programme' ELSE lu.genre END AS genre,
        coalesce(entier.valeur, lu.valeur) AS valeur
    FROM lu LEFT JOIN entier ON lu.genre = 'programme_coupe' AND entier.debut = lu.valeur
)
"""  # noqa: S608


COMMUNS = (
    ELEMENTS + "SELECT * FROM complet WHERE (genre, valeur) IN ("  # noqa: S608
    " SELECT genre, valeur FROM complet GROUP BY 1, 2 HAVING count(DISTINCT preuve_id) > 1)"
    " ORDER BY outil, preuve_id, coupe"
)


def _source(ligne: dict, avances: dict[str, int]) -> dict:
    avance = timedelta(seconds=avances.get(str(ligne["preuve_id"]), 0))

    def corriger(date: datetime | None) -> datetime | None:
        try:
            return date and date - avance
        except OverflowError:
            return date

    return ligne | {
        "premiere": corriger(ligne["premiere"]), "derniere": corriger(ligne["derniere"])
    }  # fmt: skip


def _ecart(sources: list[dict]) -> timedelta | None:
    """Le plus petit écart entre deux origines différentes. None si une seule est datée."""
    ecarts = [
        max(a["premiere"] - b["derniere"], b["premiere"] - a["derniere"], timedelta(0))
        for a, b in combinations([s for s in sources if s["premiere"]], 2)
        if a["origine"] != b["origine"]
    ]
    return min(ecarts, default=None)


def _contraires(cle: Cle, sources: list[dict], appuis: set[str]) -> list[dict]:
    genre, valeur = cle
    trouves = []
    ecart = _ecart(sources)
    if ecart is None:
        trouves.append({"code": "sans_date"})
    elif ecart > ELOIGNEES:
        trouves.append({"code": "eloignees", "jours": ecart.days})
    if _meme_origine(sources):
        trouves.append({"code": "meme_origine"})
    if NOMMEE in appuis:
        trouves.append({"code": NOMMEE})
    if genre == "adresse" and ip_address(valeur).is_private:
        trouves.append({"code": "adresse_privee"})
    if genre == "programme":
        trouves.append({"code": "nom_seul"})
    if any(s["coupe"] for s in sources):
        trouves.append({"code": "nom_coupe"})
    if genre == "compte" and valeur in COMPTES_COURANTS:
        trouves.append({"code": "compte_courant"})
    return trouves


def _meme_origine(sources: list[dict]) -> bool:
    """Des journaux sortis d'un disque ne confirment pas ce disque : ce sont les mêmes octets."""
    return len({s["origine"] for s in sources}) == 1


def _suffit(genre: str, appuis: set[str], sources: list[dict]) -> bool:
    """Joindre un site connu par son nom est banal : il faut alors un autre point d'appui.

    Une alerte seule ne relie que des faits proches : une règle peut citer un nom très courant, et
    les mêmes robots sondent tous les serveurs web."""
    banals = {INTERNET, CONNEXION} if NOMMEE in appuis else set()
    ecart = _ecart(sources)
    if ecart is not None and ecart > ELOIGNEES:
        banals |= {ALERTE, ATTAQUE_WEB}
    return bool(appuis & (SUFFISANTS[genre] - banals))


def _empreinte(cle: Cle, sources: list[dict], appuis: list[str]) -> str:
    """Change dès que le lien repose sur autre chose. Refaire une analyse à l'identique non."""
    contenu = [
        VERSION, VERSION_REGLES, *cle, appuis,
        sorted([str(s["preuve_id"]), s["outil"], s["nombre"], s["appuis"]] for s in sources),
    ]  # fmt: skip
    return hashlib.sha256(json.dumps(contenu, ensure_ascii=False).encode()).hexdigest()


def lire_avis(journal: list[dict]) -> dict[Cle, dict]:
    """Le dernier avis sur chaque lien, avec son auteur."""
    return {
        (e["details"]["genre"], e["details"]["valeur"]): {
            "decision": DECISIONS[e["action"]], "motif": e["motif"], "acteur": e["acteur"],
            "date_utc": e["date_utc"], "sha256": e["details"]["sha256"],
        }
        for e in sorted(journal, key=lambda e: e["sequence"])
        if e["action"] in DECISIONS
    }  # fmt: skip


def rapprocher(conn: psycopg.Connection, affaire: dict, journal: list[dict]) -> list[dict]:
    """Tous les éléments communs à deux preuves au moins, les mieux appuyés en tête."""
    preuves = affaire["preuves"]
    avances = {p["id"]: p["avance_s"] for p in preuves if p.get("avance_s")}
    origines = {p["id"]: p["origine_id"] for p in preuves if p.get("origine_id")}
    communs: dict[Cle, list[dict]] = {}
    for ligne in conn.cursor(row_factory=dict_row).execute(COMMUNS, {"affaire": affaire["id"]}):
        cle = ligne.pop("genre"), ligne.pop("valeur")
        preuve = str(ligne["preuve_id"])
        ligne["origine"] = origines.get(preuve, preuve)
        communs.setdefault(cle, []).append(_source(ligne, avances))
    connectees = {
        bout.partition(" port ")[0]
        for (genre, valeur), sources in communs.items()
        if genre == "connexion" and _ecart(sources) == timedelta(0)
        for bout in valeur.split(" et ")
    }
    avis = lire_avis(journal)
    liens = []
    for cle, sources in communs.items():
        genre, valeur = cle
        if genre not in GENRES:
            continue
        appuis = {a for s in sources for a in s["appuis"]}
        if genre == "adresse" and valeur in connectees:
            appuis.add(CONNEXION)
        propose = _suffit(genre, appuis, sources) and not _meme_origine(sources)
        sha256 = _empreinte(cle, sources, sorted(appuis))
        dernier = avis.get(cle)
        liens.append({
            "genre": genre, "valeur": valeur, "propose": propose, "sha256": sha256,
            "appuis": sorted(appuis - {NOMMEE}), "contraires": _contraires(cle, sources, appuis),
            "sources": sources,
            "avis": dernier and dernier | {"change": dernier["sha256"] != sha256},
        })  # fmt: skip
    liens.sort(key=lambda x: (
        not x["propose"], -len(x["appuis"]), -len({s["preuve_id"] for s in x["sources"]}),
        GENRES.index(x["genre"]), x["valeur"],
    ))  # fmt: skip
    return liens


def nommer(conn: psycopg.Connection, liens: list[dict]) -> None:
    """Donne à chaque empreinte les noms sous lesquels ce contenu a été vu : `noms`, trois au plus.

    Une empreinte ne se lit pas ; deux noms pour un même contenu sont un indice de plus."""
    fichiers = [x for x in liens if x["genre"] == "empreinte"]
    paires = {
        (str(s["analyse_id"]), n) for x in fichiers for s in x["sources"] for n in s["numeros"][:3]
    }
    lus = conn.execute(
        "SELECT analyse_id::text, numero,"
        " coalesce(donnees->>'fichier', donnees->>'chemin', donnees->>'nom')"
        " FROM noyau.constat JOIN unnest(%s::uuid[], %s::int[]) p(a, n)"
        " ON analyse_id = p.a AND numero = p.n",
        ([a for a, _ in paires], [n for _, n in paires]),
    )
    noms = {(a, n): re.split(r"[/\\]", nom)[-1] for a, n, nom in lus if nom}
    for x in liens:
        x["noms"] = []
    for x in fichiers:
        trouves = [noms.get((str(s["analyse_id"]), n)) for s in x["sources"] for n in s["numeros"]]
        x["noms"] = list(dict.fromkeys(filter(None, trouves)))[:3]


def a_relever(conn: psycopg.Connection, affaire_id: UUID) -> int:
    return conn.execute(
        f"SELECT count(*) FROM ({DERNIERES}) d WHERE elements_version <> %(version)s",  # noqa: S608
        {"affaire": affaire_id, "version": VERSION},
    ).fetchone()[0]


def constats_des_liens(liens: list[dict]) -> tuple[list[UUID], list[int]]:
    """Les constats de ces liens, en deux colonnes pour `unnest`."""
    paires = {(s["analyse_id"], n) for x in liens for s in x["sources"] for n in s["numeros"]}
    return [a for a, _ in paires], [n for _, n in paires]
