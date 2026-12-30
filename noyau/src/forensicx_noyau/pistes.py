"""Propose quelques vérifications à l'analyste, par des règles fixes.

Une piste est une question, jamais une conclusion : elle dit quoi regarder, pourquoi, et sur quels
constats elle s'appuie. Elle n'entre pas dans le rapport."""

import contextlib
import re
from collections.abc import Iterator
from datetime import timedelta
from itertools import zip_longest

import psycopg
from psycopg.rows import dict_row

from .liens import DERNIERES
from .redaction import quand

PAR_REGLE = 10
CITES_MAX = 6
JOUR, HEURE = timedelta(days=1), timedelta(hours=1)
MACHINES_MAX = 10

ARCHIVE = re.compile(r"\.(?:7z|rar|zip)$", re.IGNORECASE)
PERSONNEL = re.compile(r"^/(?:users|documents and settings)/", re.IGNORECASE)
# Un téléchargement porte un nom provisoire avant le sien : ce n'est pas une archive faite ici.
PROVISOIRE = re.compile(r"\.(?:crdownload|part|partial|download|opdownload)$", re.IGNORECASE)
VIDE = {104, 1102}
AFFICHAGE = re.compile(r"([\w.+-]+@[\w.-]+)[^<,]*<([^<>]+@[^<>]+)>")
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
        AND donnees->>'nom' ~* '\\.(7z|rar|zip|php\\d?|phtml|aspx?|ashx|jspx?|cgi)$'
    OR type = 'fichier_disque' AND type_date = 'creation'
        AND donnees->>'chemin' ~* '\\.(php\\d?|phtml|aspx?|ashx|jspx?|cgi)$'
    OR type = 'evenement' AND donnees->>'evenement' IN ('104', '1102')
    OR type = 'peripherique_usb'
    OR type = 'requete_web' AND donnees->>'statut' = '200' AND donnees->>'indices' IS NOT NULL
)
ORDER BY c.date, c.analyse_id, c.numero
"""  # noqa: E501, S608
# « chef@societe.fr <inconnu@ailleurs.com> » : le nom affiché est une autre adresse que la vraie.
AFFICHEE, VRAIE = r"([[:alnum:]_.+-]+@[[:alnum:].-]+)[^<,]*<", r"<([^<>]+@[^<>]+)>"
TROMPEUR = " OR ".join(
    f"lower(substring(donnees->>'{k}' FROM '{AFFICHEE}'))"
    f" <> lower(substring(donnees->>'{k}' FROM '{VRAIE}'))"
    for k in ("de", "a")
)
# Ce que le moteur des courriels et documents a mis en lumière, daté ou non.
DOCUMENTS = f"""
WITH derniere AS ({DERNIERES})
SELECT c.analyse_id, d.preuve_id, d.outil, c.numero, c.type, c.date, c.type_date, c.donnees
FROM noyau.constat c JOIN derniere d ON d.id = c.analyse_id
WHERE type = 'document' AND donnees->>'extension_trompeuse' = 'true'
        AND donnees->>'contenu' ~ '^(document|classeur|présentation|PDF|archive|texte [RO])'
    OR type = 'courriel' AND (donnees->>'recupere' = 'true' OR {TROMPEUR})
    OR type = 'fichier_en_ligne' AND donnees->>'compte' IS NOT NULL
ORDER BY c.analyse_id, c.numero
LIMIT 20000
"""  # noqa: S608
EFFACEMENTS = f"""
WITH derniere AS ({DERNIERES})
SELECT c.analyse_id, d.preuve_id, d.outil, c.numero, c.type, c.date, c.type_date, c.donnees
FROM noyau.constat c JOIN derniere d ON d.id = c.analyse_id
WHERE type = 'changement_fichier' AND type_date = 'effacement'
    AND donnees->>'entree' = ANY(%(entrees)s)
ORDER BY c.date, c.numero
"""  # noqa: S608
FORMATAGES = f"""
WITH derniere AS ({DERNIERES})
SELECT c.analyse_id, d.preuve_id, d.outil, c.numero, c.type, c.date, c.type_date, c.donnees
FROM noyau.constat c JOIN derniere d ON d.id = c.analyse_id
WHERE type = 'partition' AND (donnees->>'effaces_avant_formatage')::int > 0
ORDER BY c.analyse_id, c.numero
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
                    f"Elle est apparue {quand(c['date'])}, puis a été effacée {quand(e['date'])}.",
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
                f"Il a été branché {quand(usb['date'])}, dans l'heure qui suit l'arrivée de"
                f" l'archive « {a['donnees']['nom']} », {quand(a['date'])}. Rien ne dit que"
                " l'archive y a été copiée.",
                a, usb,
            )  # fmt: skip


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
    return d.get("chemin") or f"{d.get('dossier') or ''}/{d.get('nom')}"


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
            if chemin.lower().endswith(adresse) and timedelta(0) <= c["date"] - f["date"] <= JOUR:
                vus.add(adresse)
                ailleurs = f["origine"] != c["origine"]
                yield _piste(
                    "script_depose",
                    f"Extrayez et lisez « {chemin} ». Cherchez comment il est arrivé, et toutes les"
                    " requêtes qui le demandent.",
                    f"Ce script est apparu à cet endroit {quand(f['date'])}."
                    f" {c['donnees'].get('origine')} l'a demandé {quand(c['date'])}, avec"
                    f" un indice relevé : {c['donnees']['indices']}."
                    + (" Les deux heures viennent de preuves différentes : comparez leurs horloges."
                       if ailleurs else ""),
                    f, c,
                )  # fmt: skip
                break


def _formatages(partitions: list[dict], noms: dict[str, str]) -> Iterator[dict]:
    for c in partitions:
        d = c["donnees"]
        volume = f"le volume « {d['nom']} »" if d.get("nom") else "ce support"
        # La date reste celle de l'ordinateur : rien ne donne son fuseau.
        yield _piste(
            "support_formate",
            f"Cherchez qui a formaté {volume}, et ce qu'il contenait avant : ses fichiers effacés"
            " peuvent encore se lire et s'extraire.",
            f"« {noms.get(str(c['preuve_id']), 'Ce support')} » semble avoir été formaté"
            f" {quand(c['date']).removesuffix(' UTC')}, à l'heure de l'ordinateur : tous les"
            f" fichiers plus vieux ({d['effaces_avant_formatage']}) sont effacés. Un support vidé,"
            " puis renommé, laisserait la même trace.",
            c,
        )  # fmt: skip


def _deguises(constats: list[dict], noms: dict[str, str]) -> Iterator[dict]:
    """Une seule piste pour l'affaire : le même document passe souvent d'un support à l'autre."""
    # Le même document, sorti deux fois du même disque, ne compte qu'une fois.
    par_preuve: dict[str, dict[str, dict]] = {}
    for c in constats:
        par_preuve.setdefault(c["origine"], {}).setdefault(c["donnees"]["sha256"], c)
    if not par_preuve:
        return
    distincts = {sha: c for lus in par_preuve.values() for sha, c in lus.items()}
    n, d = len(distincts), next(iter(next(iter(par_preuve.values())).values()))["donnees"]
    ou = ", ".join(
        f"{len(lus)} dans « {noms.get(origine, 'une preuve')} »"
        for origine, lus in par_preuve.items()
    )
    yield _piste(
        "documents_deguises",
        "Lisez ces documents et cherchez qui les a renommés, et pourquoi.",
        ("Un document porte" if n == 1 else f"{n} documents différents portent")
        + f" un nom qui cache le vrai contenu : {ou}. Le premier, « {d['fichier']} », contient :"
        f" {d['contenu']}.",
        # À tour de rôle, pour que chaque preuve soit citée.
        *(c for rang in zip_longest(*(lus.values() for lus in par_preuve.values()))
          for c in rang if c),
    )  # fmt: skip


def _documents(constats: list[dict]) -> Iterator[dict]:
    """Une piste par sorte et par preuve : elle en cite quelques-uns et dit combien ils sont."""
    groupes: dict[tuple, list[dict]] = {}
    for c in constats:
        d = c["donnees"]
        if c["type"] == "document":
            continue
        if c["type"] == "courriel":
            if d.get("recupere"):
                groupes.setdefault(("courriel", c["origine"], None), []).append(c)
            for champ in (str(d.get("de") or ""), str(d.get("a") or "")):
                if (m := AFFICHAGE.search(champ)) and m[1].lower() != m[2].lower():
                    cle = ("trompeur", c["origine"], (m[1].lower(), m[2].lower()))
                    groupes.setdefault(cle, []).append(c)
            continue
        groupes.setdefault((c["type"], c["origine"], d.get("compte")), []).append(c)
    for (type_, _, compte), g in groupes.items():
        if type_ == "trompeur":
            affichee, vraie = compte
            yield _piste(
                "adresse_trompeuse",
                f"Demandez au titulaire de « {affichee} » s'il a écrit ces messages, et cherchez"
                " ce qui a été envoyé en réponse.",
                f"{len(g)} courriel(s) affichent l'adresse « {affichee} », mais la vraie adresse"
                f" est « {vraie} ».",
                *g,
            )  # fmt: skip
        elif type_ == "courriel":
            yield _piste(
                "courriels_effaces",
                "Lisez ces courriels effacés, puis demandez les originaux au serveur.",
                f"{len(g)} courriel(s) effacé(s) ont été retrouvés dans une boîte.", *g,
            )  # fmt: skip
        else:
            yield _piste(
                "compte_en_ligne",
                f"Demandez à {g[0]['donnees'].get('service')} le contenu et l'historique du compte"
                f" « {compte} », par la voie légale.",
                f"Cet ordinateur a synchronisé des fichiers avec ce compte : {len(g)} trace(s).",
                *g,
            )  # fmt: skip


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

    def lire(requete: str, heure_locale: bool = False, **valeurs) -> list[dict]:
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
        return [c for c in lus if heure_locale or not c["donnees"].get("heure_locale")]

    constats = lire(CANDIDATS)
    entrees = [c["donnees"].get("entree") for c in _creations(constats)]
    effacements = lire(EFFACEMENTS, entrees=entrees) if entrees else []
    adresses = [x["valeur"] for x in liens if x["genre"] == "adresse" and x["propose"]]
    externes = lire(EXTERNES, adresses=adresses) if adresses else []
    noms = {p["id"]: p["nom"] for p in preuves}
    documents = lire(DOCUMENTS)
    deguises = [c for c in documents if c["type"] == "document"]
    regles = (
        _scripts(constats), _journaux(constats), _archives(constats, effacements),
        _supports(constats), _formatages(lire(FORMATAGES, heure_locale=True), noms),
        _deguises(deguises, noms), _documents(documents), _machines(liens, externes),
    )  # fmt: skip
    return [p for regle in regles for p in list(regle)[:PAR_REGLE]]
