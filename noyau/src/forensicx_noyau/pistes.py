"""Propose quelques vérifications à l'analyste, par des règles fixes.

Une piste est une question, jamais une conclusion : elle dit quoi regarder, pourquoi, et sur quels
constats elle s'appuie. Elle n'entre pas dans le rapport."""

import contextlib
import re
from collections.abc import Iterator
from datetime import datetime, timedelta

import psycopg
from psycopg.rows import dict_row

from .elements import CHEMIN, inhabituel
from .liens import DERNIERES
from .redaction import quand

PAR_REGLE = 10
CITES_MAX = 6
JOUR, HEURE = timedelta(days=1), timedelta(hours=1)
DIX_MINUTES = timedelta(minutes=10)
MACHINES_MAX = 10

ARCHIVE = re.compile(r"\.(?:7z|rar|zip)$", re.IGNORECASE)
PERSONNEL = re.compile(r"^/(?:users|documents and settings)/", re.IGNORECASE)
# Un téléchargement porte un nom provisoire avant le sien : ce n'est pas une archive faite ici.
PROVISOIRE = re.compile(r"\.(?:crdownload|part|partial|download|opdownload)$", re.IGNORECASE)
SID = re.compile(r"^S-1-5-21-[\d-]+$", re.MULTILINE)
ADMINISTRATEURS = re.compile(r"^(?:S-1-5-32-544|S-1-5-21-[\d-]+-(?:512|519))$", re.MULTILINE)
CREE, AJOUTE, VIDE = {4720}, {4728, 4732, 4756}, {104, 1102}
LANCEURS = {
    "tache_planifiee": "la tâche planifiée",
    "service_windows": "le service",
    "demarrage_automatique": "le démarrage automatique",
}
INDICES_DE_SCRIPT = re.compile(
    r"commande du système|code PHP injecté|script appelé dans un dossier de dépôt"
    r"|porte dérobée connue"
)
SCRIPT = re.compile(r"\.(?:php\d?|phtml|aspx?|ashx|jspx?|cgi)$", re.IGNORECASE)

# Un seul passage sur les constats de l'affaire, puis tout se compare en mémoire.
CANDIDATS = f"""
WITH derniere AS ({DERNIERES})
SELECT c.analyse_id, d.preuve_id, d.outil, c.numero, c.type, c.date, c.type_date, c.donnees
FROM noyau.constat c JOIN derniere d ON d.id = c.analyse_id
WHERE date IS NOT NULL AND (
    type = 'changement_fichier' AND type_date IN ('creation', 'renommage')
        AND donnees->>'nom' ~* '\\.(7z|rar|zip|exe|dll|scr|ps1|bat|cmd|vbs|js|php\\d?|phtml|aspx?|ashx|jspx?|cgi)$'
    OR type = 'fichier_disque' AND type_date = 'creation'
        AND donnees->>'chemin' ~* '\\.(exe|dll|scr|ps1|bat|cmd|vbs|js|php\\d?|phtml|aspx?|ashx|jspx?|cgi)$'
    OR type = 'evenement' AND donnees->>'evenement' IN ('4720', '4728', '4732', '4756', '104', '1102')
    OR type IN ('peripherique_usb', 'tache_planifiee', 'service_windows', 'demarrage_automatique')
    OR type = 'requete_web' AND donnees->>'statut' = '200' AND donnees->>'indices' IS NOT NULL
)
ORDER BY c.date, c.analyse_id, c.numero
"""  # noqa: E501, S608
EFFACEMENTS = f"""
WITH derniere AS ({DERNIERES})
SELECT c.analyse_id, d.preuve_id, d.outil, c.numero, c.type, c.date, c.type_date, c.donnees
FROM noyau.constat c JOIN derniere d ON d.id = c.analyse_id
WHERE type = 'changement_fichier' AND type_date = 'effacement'
    AND donnees->>'entree' = ANY(%(entrees)s)
ORDER BY c.date, c.numero
"""  # noqa: S608
DEBUTS = f"""
WITH derniere AS ({DERNIERES})
SELECT d.preuve_id, min(c.date) AS date, '{{}}'::jsonb AS donnees
FROM noyau.constat c JOIN derniere d ON d.id = c.analyse_id
WHERE type = 'evenement' AND date IS NOT NULL GROUP BY 1
"""  # noqa: S608
EXTERNES = f"""
WITH derniere AS ({DERNIERES})
SELECT c.analyse_id, d.preuve_id, d.outil, c.numero, c.type, c.date, c.type_date, c.donnees
FROM noyau.constat c JOIN derniere d ON d.id = c.analyse_id
WHERE type = 'adresse_externe' AND donnees->>'adresse' = ANY(%(adresses)s)
ORDER BY c.analyse_id, c.numero
"""  # noqa: S608


def _piste(code: str, verifier: str, raison: str, *constats: dict) -> dict:
    return {
        "code": code, "verifier": verifier, "raison": raison,
        "constats": [
            {"analyse_id": str(c["analyse_id"]), "numero": c["numero"]}
            for c in constats[:CITES_MAX]
        ],
    }  # fmt: skip


def _creations(constats: list[dict]) -> Iterator[dict]:
    """Les archives faites sur l'ordinateur, dans le dossier d'une personne."""
    for c in constats:
        d = c["donnees"]
        dossier = d.get("dossier") or ""
        if c["type"] != "changement_fichier" or not ARCHIVE.search(d["nom"]):
            continue
        if d.get("nature") == "dossier" or not PERSONNEL.match(dossier):
            continue
        if "/appdata/" in f"{dossier}/".lower() and d["nom"].lower().endswith(".zip"):
            continue
        ancien = d.get("ancien_nom") or ""
        # 7-Zip écrit d'abord « nom.7z.tmp ». Renommer une archive n'en crée pas une.
        if c["type_date"] == "creation" or not (
            ARCHIVE.search(ancien) or PROVISOIRE.search(ancien)
        ):
            yield c


def _archives(constats: list[dict], effacements: list[dict]) -> Iterator[dict]:
    par_entree: dict[tuple, list[dict]] = {}
    for e in effacements:
        par_entree.setdefault((e["analyse_id"], e["donnees"]["entree"]), []).append(e)
    for c in _creations(constats):
        for e in par_entree.get((c["analyse_id"], c["donnees"].get("entree")), []):
            if timedelta(0) <= e["date"] - c["date"] <= JOUR:
                yield _piste(
                    "archive_effacee",
                    f"Cherchez ce que contenait l'archive « {c['donnees']['nom']} », et si elle est"
                    " sortie de l'ordinateur : copie restante, support branché, envoi sur le"
                    " réseau.",
                    f"Elle a été créée {quand(c['date'])}, puis effacée {quand(e['date'])}.",
                    c, e,
                )  # fmt: skip
                break


def _supports(constats: list[dict]) -> Iterator[dict]:
    archives = list(_creations(constats))
    for usb in (c for c in constats if c["type"] == "peripherique_usb"):
        avant = [
            a for a in archives
            if a["origine"] == usb["origine"] and timedelta(0) <= usb["date"] - a["date"] <= HEURE
        ]  # fmt: skip
        if avant:
            a = avant[-1]
            yield _piste(
                "support_apres_archive",
                f"Cherchez ce qui a été copié sur le support USB « {usb['donnees'].get('nom')} »."
                " Demandez le support s'il existe encore.",
                f"Il a été branché {quand(usb['date'])}, dans l'heure qui suit la création de"
                f" l'archive « {a['donnees']['nom']} », {quand(a['date'])}. Rien ne dit que"
                " l'archive y a été copiée.",
                a, usb,
            )  # fmt: skip


def _comptes(constats: list[dict], debuts: dict[str, datetime]) -> Iterator[dict]:
    evenements = [c for c in constats if c["type"] == "evenement"]
    for cree in evenements:
        if cree["donnees"]["evenement"] not in CREE:
            continue
        if cree["date"] - debuts[cree["origine"]] < JOUR:
            continue
        textes = cree["donnees"].get("valeurs") or ""
        sid = SID.search(textes)
        for ajout in evenements if sid else ():
            valeurs = ajout["donnees"].get("valeurs") or ""
            if (
                ajout["donnees"]["evenement"] in AJOUTE
                and ajout["origine"] == cree["origine"]
                and timedelta(0) <= ajout["date"] - cree["date"] <= JOUR
                and (m := SID.search(valeurs)) and m[0] == sid[0]
                and ADMINISTRATEURS.search(valeurs)
            ):  # fmt: skip
                nom = textes.partition("\n")[0]
                yield _piste(
                    "compte_administrateur",
                    f"Demandez si la création du compte « {nom} » était prévue. Cherchez qui l'a"
                    " créé, et ses connexions.",
                    f"Il a été créé {quand(cree['date'])}, puis ajouté à un groupe"
                    f" d'administrateurs {quand(ajout['date'])}.",
                    cree, ajout,
                )  # fmt: skip
                break


def _journaux(constats: list[dict]) -> Iterator[dict]:
    groupes: list[list[dict]] = []
    for c in constats:
        d = c["donnees"]
        if (
            c["type"] != "evenement" or d["evenement"] not in VIDE
            or "eventlog" not in str(d.get("source")).lower()
        ):  # fmt: skip
            continue
        for g in groupes:
            if g[0]["origine"] == c["origine"] and c["date"] - g[-1]["date"] <= HEURE:
                g.append(c)
                break
        else:
            groupes.append([c])
    for g in groupes:
        ordinateur = g[0]["donnees"].get("ordinateur")
        yield _piste(
            "journal_vide",
            f"Cherchez qui a vidé les journaux de {ordinateur}, et ce qui s'est passé avant : une"
            " autre machine ou une sauvegarde peut l'avoir gardé.",
            f"Windows a noté {len(g)} fois qu'un journal a été vidé, la première"
            f" {quand(g[0]['date'])}." if len(g) > 1 else
            f"Windows a noté qu'un journal a été vidé {quand(g[0]['date'])}.",
            *g,
        )  # fmt: skip


def _chemin(c: dict) -> str:
    d = c["donnees"]
    brut = d.get("chemin") or f"{d.get('dossier') or ''}/{d.get('nom')}"
    return brut.replace("\\", "/").lower()


def _installations(constats: list[dict]) -> Iterator[dict]:
    fichiers: dict[tuple[str, str], list[dict]] = {}
    for c in constats:
        if c["type"] in ("changement_fichier", "fichier_disque"):
            fichiers.setdefault((c["origine"], _chemin(c)), []).append(c)
    vus = set()
    for c in constats:
        if c["type"] not in LANCEURS:
            continue
        d = c["donnees"]
        texte = (
            f"{d.get('commande') or ''} {d.get('arguments') or ''} {d.get('bibliotheque') or ''}"
        )
        for trouve in CHEMIN.finditer(texte[:20_000]):
            dossier, barre, _ = trouve.group().rpartition("\\")
            chemin = trouve.group().partition(":")[2].replace("\\", "/").lower()
            proches = [
                f for f in fichiers.get((c["origine"], chemin), [])
                if abs(f["date"] - c["date"]) <= DIX_MINUTES
            ]  # fmt: skip
            if not proches or not inhabituel(dossier + barre) or (c["origine"], chemin) in vus:
                continue
            vus.add((c["origine"], chemin))
            f = proches[0]
            yield _piste(
                "programme_installe",
                f"Extrayez et examinez « {trouve.group()} ». Cherchez ce qui l'a déposé.",
                f"Le fichier a été créé {quand(f['date'])}, dans un dossier inhabituel pour un"
                f" programme. {LANCEURS[c['type']].capitalize()} « {d.get('nom')} », qui le lance,"
                f" date de moins de dix minutes d'écart : {quand(c['date'])}. Une installation"
                " normale peut faire pareil.",
                f, c,
            )  # fmt: skip


def _scripts(constats: list[dict]) -> Iterator[dict]:
    fichiers = [
        (c, _chemin(c)) for c in constats
        if c["type"] in ("changement_fichier", "fichier_disque") and SCRIPT.search(_chemin(c))
    ]  # fmt: skip
    vus = set()
    for c in constats:
        if c["type"] != "requete_web" or not INDICES_DE_SCRIPT.search(c["donnees"]["indices"]):
            continue
        adresse = str(c["donnees"].get("adresse") or "").partition("?")[0].lower()
        if not SCRIPT.search(adresse) or adresse in vus:
            continue
        for f, chemin in fichiers:
            if chemin.endswith(adresse) and timedelta(0) <= c["date"] - f["date"] <= JOUR:
                vus.add(adresse)
                ailleurs = f["origine"] != c["origine"]
                yield _piste(
                    "script_depose",
                    f"Extrayez et lisez « {chemin} ». Cherchez comment il est arrivé, et toutes les"
                    " requêtes qui le demandent.",
                    f"Ce script a été créé {quand(f['date'])}. {c['donnees'].get('origine')} l'a"
                    f" demandé {quand(c['date'])}, avec un indice relevé :"
                    f" {c['donnees']['indices']}."
                    + (" Les deux heures viennent de preuves différentes : comparez leurs horloges."
                       if ailleurs else ""),
                    f, c,
                )  # fmt: skip
                break


def _machines(liens: list[dict], externes: list[dict]) -> Iterator[dict]:
    adresses = {x["valeur"]: x for x in liens if x["genre"] == "adresse" and x["propose"]}
    vus = set()
    for c in externes:
        d = c["donnees"]
        machines = [m.strip() for m in str(d.get("machines") or "").split(",") if m.strip()]
        # « et 12 autres » : trop de machines pour désigner lesquelles regarder.
        if d["adresse"] in vus or not 2 <= len(machines) <= MACHINES_MAX or " et " in machines[-1]:
            continue
        vus.add(d["adresse"])
        lien = adresses[d["adresse"]]
        appui = next(
            (
                {"analyse_id": s["analyse_id"], "numero": s["numeros"][0]}
                for s in lien["sources"] if s["analyse_id"] != c["analyse_id"] and s["numeros"]
            ),
            None,
        )  # fmt: skip
        yield _piste(
            "autres_machines",
            f"Regardez chaque machine qui a échangé avec {d['adresse']} : {', '.join(machines)}."
            " Demandez une copie de celles qui ne sont pas encore dans l'affaire.",
            "Cette adresse est proposée comme lien entre plusieurs preuves, et la capture montre"
            f" {len(machines)} machines qui l'ont jointe.",
            *([c, appui] if appui else [c]),
        )  # fmt: skip


def proposer(conn: psycopg.Connection, fiche: dict, liens: list[dict]) -> list[dict]:
    """Les pistes de l'affaire, règle par règle. Aucune ne dit qu'il n'y a rien d'autre."""
    preuves = fiche["preuves"]
    avances = {p["id"]: timedelta(seconds=p["avance_s"]) for p in preuves if p.get("avance_s")}
    origines = {p["id"]: p["origine_id"] for p in preuves if p.get("origine_id")}

    def lire(requete: str, **valeurs) -> list[dict]:
        lus = conn.cursor(row_factory=dict_row).execute(
            requete, {"affaire": fiche["id"]} | valeurs
        ).fetchall()  # fmt: skip
        for c in lus:
            preuve = str(c["preuve_id"])
            c["origine"] = origines.get(preuve, preuve)
            if c["date"] and preuve in avances:
                with contextlib.suppress(OverflowError):
                    c["date"] -= avances[preuve]
        # L'heure de l'ordinateur, sans fuseau connu, ne se compare à aucune autre.
        return [c for c in lus if not c["donnees"].get("heure_locale")]

    constats = lire(CANDIDATS)
    entrees = [c["donnees"].get("entree") for c in _creations(constats)]
    effacements = lire(EFFACEMENTS, entrees=entrees) if entrees else []
    debuts: dict[str, datetime] = {}
    if any(c["type"] == "evenement" for c in constats):
        for c in lire(DEBUTS):
            debuts[c["origine"]] = min(debuts.get(c["origine"], c["date"]), c["date"])
    adresses = [x["valeur"] for x in liens if x["genre"] == "adresse" and x["propose"]]
    externes = lire(EXTERNES, adresses=adresses) if adresses else []
    regles = (
        _scripts(constats), _installations(constats), _comptes(constats, debuts),
        _journaux(constats), _archives(constats, effacements), _supports(constats),
        _machines(liens, externes),
    )  # fmt: skip
    return [p for regle in regles for p in list(regle)[:PAR_REGLE]]
