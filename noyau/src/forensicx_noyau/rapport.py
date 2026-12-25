"""Rapport d'une affaire. Chaque phrase cite des constats, et chaque constat remonte à l'original.

Les phrases n'existent que dans le journal du registre. Le rapport est une page HTML autonome."""

import hashlib
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from html import escape
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

NATURES = {"fait": "Faits constatés", "interpretation": "Interprétation de l'analyste"}
OUTILS = {
    "volatility": "Volatility 3", "hayabusa": "Hayabusa", "plaso": "Plaso", "zeek": "Zeek",
    "sleuthkit": "The Sleuth Kit", "suricata": "Suricata", "web": "Journaux web",
    "programme": "Examen de programme", "extraction": "Extraction d'un fichier",
}  # fmt: skip
ETATS = {
    "en_attente": "en attente", "en_cours": "en cours", "terminee": "terminée",
    "partielle": "incomplète", "echouee": "échec", "annulee": "annulée",
}  # fmt: skip
TYPES = {
    "alerte": "Alerte", "evenement": "Événement", "processus": "Processus",
    "connexion": "Connexion en mémoire", "zone_executable": "Code en mémoire",
    "systeme": "Système", "fichier_disque": "Fichier du disque",
    "modification_fichier": "Fichier modifié", "changement_fichier": "Changement noté par Windows",
    "tache_planifiee": "Tâche planifiée", "visite_web": "Page visitée",
    "telechargement_web": "Téléchargement", "execution_programme": "Trace de programme",
    "demarrage_automatique": "Démarrage automatique", "service_windows": "Service Windows",
    "compte_windows": "Compte Windows", "peripherique_usb": "Clé USB",
    "saisie_windows": "Saisie", "reglage_windows": "Réglage de Windows",
    "partition": "Partition", "journal_windows": "Journal Windows", "machine": "Machine",
    "adresse_externe": "Adresse d'Internet", "echange_web": "Échange web",
    "nom_demande": "Nom demandé", "session_tls": "Session chiffrée",
    "certificat": "Certificat", "fichier": "Fichier vu sur le réseau",
    "echange": "Échange réseau", "flux": "Connexion réseau",
    "requete_web": "Requête reçue par un serveur web", "visiteur_web": "Visiteur d'un serveur web",
    "journal_web": "Journal de serveur web", "programme_examine": "Fichier examiné",
    "regle_yara": "Règle YARA reconnue", "capacite": "Capacité d'un programme",
    "texte_programme": "Texte d'un programme", "fichier_extrait": "Fichier extrait",
}  # fmt: skip
GENRES = {
    "adresse": "Adresse IP", "domaine": "Domaine", "programme": "Programme",
    "empreinte": "Empreinte de fichier", "compte": "Compte", "machine": "Machine",
}  # fmt: skip
VALEUR_MAX = 1500
MOIS = (
    "janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre",
    "octobre", "novembre", "décembre",
)  # fmt: skip
# Ces caractères changent l'ordre ou la lecture d'un nom sans se voir : « gpj.exe » affiché
# « exe.jpg ». Le rapport les montre.
INVISIBLES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069]")
# Ce qu'une phrase affirme de vérifiable : adresse, empreinte, date, heure, nom de fichier, nombre.
DATE_ISO = re.compile(r"\d{4}-\d\d-\d\dt\d\d:\d\d:\d\d(?:\.\d+)?(?:z|\+00:00)")
VALEURS = re.compile(
    r"[0-9a-fA-F]{32,}"
    r"|(?:[0-9a-fA-F]{1,4}:|:){2,}[0-9a-fA-F]{0,4}(?![\w:])"
    r"|\d{1,3}(?:\.\d{1,3}){3}"
    r"|\d{4}-\d{2}-\d{2}"
    r"|\d{1,2}/\d{1,2}/\d{4}"
    r"|\d{1,2}:\d{2}(?::\d{2})?"
    r"|\d{1,2} h \d{2}"
    r"|(?:\d{1,2}(?:er)? )?(?:" + "|".join(MOIS) + r") \d{4}"
    r"|\w[\w\-]*(?:\.[\w\-]+)*\.[a-zA-Z]\w{1,9}\b"
    r"|(?<![\w-])\d+(?!\w)",
)  # fmt: skip


def texte(valeur: object) -> str:
    """Une valeur venue d'une preuve, rendue inoffensive pour une page HTML."""
    if isinstance(valeur, bool):
        valeur = "oui" if valeur else "non"
    elif isinstance(valeur, dict | list):
        valeur = json.dumps(valeur, ensure_ascii=False)
    brut = str(valeur)
    if len(brut) > VALEUR_MAX:
        brut = brut[:VALEUR_MAX] + " […] (coupé ici, entier dans la plateforme)"
    return escape(INVISIBLES.sub(lambda c: f"[U+{ord(c[0]):04X}]", brut))


def instant(date: datetime | str | None) -> str:
    if not date:
        return ""
    if isinstance(date, str):
        date = datetime.fromisoformat(date)
    return f"{date.astimezone(UTC):%d/%m/%Y %H:%M:%S} UTC"


def _personne(acteur: str) -> str:
    return texte(acteur.split(" (")[0])


def _citations(inscrites: str) -> list[dict]:
    """« analyse/numéro », séparés par un blanc, comme le registre les inscrit."""
    paires = (c.split("/") for c in inscrites.split())
    return [{"analyse_id": a, "numero": int(n)} for a, n in paires]


def lire_phrases(journal: list[dict]) -> list[dict]:
    """Les phrases ajoutées et pas retirées, avec leur auteur."""
    phrases: dict[str, dict] = {}
    for e in sorted(journal, key=lambda e: e["sequence"]):
        d = e["details"]
        if e["action"] == "phrase_ajoutee":
            phrases[d["phrase_id"]] = {
                "id": d["phrase_id"], "nature": d["nature"], "texte": e["motif"],
                "constats": _citations(d["constats"]), "sha256": d["sha256"],
                "proposee_par_ia": bool(d.get("envoi_id")),
                "acteur": e["acteur"], "date_utc": e["date_utc"],
            }  # fmt: skip
        elif e["action"] == "phrase_retiree":
            phrases.pop(d["phrase_id"], None)
    return list(phrases.values())


def empreintes_validees(journal: list[dict]) -> set[str]:
    return {e["details"]["sha256"] for e in journal if e["action"] == "rapport_valide"}


def lire_constats(conn: psycopg.Connection, affaire: dict, cites: Iterable[dict]) -> dict:
    """Les constats cités qui existent dans cette affaire, par analyse et numéro."""
    cles = sorted({(str(c["analyse_id"]), c["numero"]) for c in cites})
    avances = {p["id"]: p.get("avance_s") or 0 for p in affaire["preuves"]}
    trouves = {}
    for c in conn.cursor(row_factory=dict_row).execute(
        "SELECT c.*, a.preuve_id, a.copie_id, a.outil, a.version, a.sha256_manifeste"
        " FROM noyau.constat c JOIN noyau.analyse a ON a.id = c.analyse_id"
        " WHERE a.affaire_id = %s AND a.etat IN ('terminee', 'partielle') AND"
        " (c.analyse_id, c.numero) IN (SELECT * FROM unnest(%s::uuid[], %s::int[]))",
        (affaire["id"], [a for a, _ in cles], [n for _, n in cles]),
    ):
        c["date_origine"] = c["date"]
        if c["date"]:
            try:
                c["date"] -= timedelta(seconds=avances.get(str(c["preuve_id"]), 0))
            except OverflowError:
                pass
        trouves[str(c["analyse_id"]), c["numero"]] = c
    return trouves


def cle(cite: dict) -> tuple[str, int]:
    return str(cite["analyse_id"]), cite["numero"]


def empreinte(constats: Iterable[dict]) -> str:
    """Prouve plus tard que les constats lus sont ceux que la personne a cités."""
    contenu = [
        [str(c["analyse_id"]), c["numero"], c["type"], c["type_date"],
         c["date_origine"] and c["date_origine"].astimezone(UTC).isoformat(),
         c["sources"], c["donnees"]]
        for c in constats
    ]  # fmt: skip
    return hashlib.sha256(
        json.dumps(contenu, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()


def _aplatir(valeur: object) -> str:
    """Les textes d'un constat sur une ligne, sans l'échappement du JSON."""
    if isinstance(valeur, dict):
        return "\n".join(_aplatir(v) for v in valeur.values())
    return " ".join(str(valeur).split()).lower()


def _ecritures(date: datetime) -> set[str]:
    """Les façons d'écrire une date dans une phrase."""
    d = date.astimezone(UTC)
    mois = f"{MOIS[d.month - 1]} {d.year}"
    return {
        f"{d:%Y-%m-%d}", f"{d:%d/%m/%Y}", f"{d.day}/{d.month}/{d.year}", f"{d:%H:%M}",
        f"{d:%H:%M:%S}", f"{d.hour}:{d:%M}", f"{d.hour} h {d:%M}", f"{d:%H} h {d:%M}",
        mois, f"{d.day} {mois}", f"{d.day:02} {mois}", f"{d.day}er {mois}",
    }  # fmt: skip


def valeurs_absentes(phrase: str, constats: Iterable[dict], preuves: Iterable[dict]) -> list[str]:
    """Adresses, dates, noms de fichier et nombres de la phrase qu'aucun constat cité ne contient.

    Une valeur absente n'est pas toujours fausse : la phrase a pu compter ou arrondir."""
    noms = {str(p["id"]): p["nom"].lower() for p in preuves}
    connus, dates = [], set()
    for c in constats:
        connus += [_aplatir(c["donnees"]), noms.get(str(c["preuve_id"]), "")]
        lues = {c["date"], c["date_origine"]} - {None}
        for iso in DATE_ISO.findall(connus[-2]):
            try:
                lues.add(datetime.fromisoformat(iso.upper()))
            except ValueError:
                pass
        dates |= {e for d in lues for e in _ecritures(d)}
    contenu = "\n".join(connus)

    def retirer(citation: re.Match) -> str:
        """Une citation exacte ne se découpe pas."""
        return "" if _aplatir(citation[1]).removesuffix("…") in contenu else citation[0]

    absentes = []
    for trouve in VALEURS.finditer(re.sub(r"« ([^»]*) »", retirer, phrase)):
        valeur = trouve[0].lower()
        # Un nombre ne doit pas être reconnu à l'intérieur d'un autre : 10 dans 4100.
        present = re.search(rf"(?<!\w){re.escape(valeur)}(?!\w)", contenu)
        if not present and valeur not in dates and trouve[0] not in absentes:
            absentes.append(trouve[0])
    return absentes


def etablir(conn: psycopg.Connection, affaire: dict, journal: list[dict]) -> list[dict]:
    """Les phrases du rapport, chacune avec ses constats relus et ce qui cloche."""
    phrases = lire_phrases(journal)
    trouves = lire_constats(conn, affaire, [c for p in phrases for c in p["constats"]])
    for p in phrases:
        lus = [trouves[cle(c)] for c in p["constats"] if cle(c) in trouves]
        p["change"] = len(lus) != len(p["constats"]) or empreinte(lus) != p["sha256"]
        p["absentes"] = valeurs_absentes(p["texte"], lus, affaire["preuves"])
        p["constats"] = lus
    # Les faits dans l'ordre où ils se sont produits, ceux sans date à la fin.
    fin = datetime.max.replace(tzinfo=UTC)
    phrases.sort(key=lambda p: (
        list(NATURES).index(p["nature"]),
        min((c["date"] for c in p["constats"] if c["date"]), default=fin)
        if p["nature"] == "fait" else fin,
    ))  # fmt: skip
    return phrases


STYLE = """
body{font:11pt/1.5 Georgia,"Liberation Serif",serif;color:#12303a;max-width:46rem;margin:2rem auto;
padding:0 1rem}
h1,h2,h3,table,small,.etat{font-family:"Liberation Sans",Arial,sans-serif}
h1{font-size:1.7rem;line-height:1.2;margin:0 0 .3rem}h2{font-size:1.2rem;margin:2rem 0 .5rem}
h3{font-size:1rem;margin:1.2rem 0 .3rem}p{margin:.4rem 0}
.etat{padding:.6rem .9rem;border:2px solid;font-weight:700}.brouillon{color:#a3212b}
ol.phrases{padding-left:1.6rem}ol.phrases li{margin:.7rem 0}
small{display:block;color:#4a646d;font-size:.82rem}
table{border-collapse:collapse;width:100%;font-size:.82rem;margin:.5rem 0}
th,td{border:1px solid #bccbd0;padding:.3rem .5rem;text-align:left;vertical-align:top;
overflow-wrap:anywhere}
th{background:#e6edef;white-space:nowrap}
code{font-family:"Liberation Mono",Consolas,monospace;font-size:.85em;overflow-wrap:anywhere}
.constat{border-top:1px solid #bccbd0;padding-top:.3rem}a{color:#17606e}
@media print{body{margin:0;max-width:none}h2,h3{break-after:avoid}
tr,.phrases li{break-inside:avoid}}
"""


def _tableau(titres: list[str], lignes: list[list[str]]) -> str:
    """Les cellules sont déjà échappées."""
    tete = "".join(f'<th scope="col">{t}</th>' for t in titres)
    corps = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in x) + "</tr>" for x in lignes)
    return f"<table><thead><tr>{tete}</tr></thead><tbody>{corps}</tbody></table>"


def _phrase(p: dict, reperes: dict) -> str:
    refs = ", ".join(f'<a href="#c{reperes[cle(c)]}">C{reperes[cle(c)]}</a>' for c in p["constats"])
    notes = f"Écrite par {_personne(p['acteur'])} le {instant(p['date_utc'])}."
    if p.get("proposee_par_ia"):
        notes += " Rédigée à partir d'un texte proposé par une IA, relu par cette personne."
    if p["change"]:
        notes += " <strong>Un constat cité a disparu ou changé : phrase à revoir.</strong>"
    if p["absentes"]:
        notes += f" Valeurs absentes des constats cités : {texte(', '.join(p['absentes']))}."
    return f"<li>{texte(p['texte'])} [{refs or 'aucun constat'}]<small>{notes}</small></li>"


def _limites(affaire: dict, analyses: list[dict], phrases: list[dict], liens: list[dict]) -> list:
    noms = {p["id"]: p["nom"] for p in affaire["preuves"]}
    vues = {str(a["preuve_id"]) for a in analyses if a["etat"] in ("terminee", "partielle")}
    limites = []
    for p in affaire["preuves"]:
        if p["id"] not in vues:
            limites.append(f"La preuve « {texte(p['nom'])} » n'a été lue par aucun outil.")
    for a in analyses:
        if a["etat"] != "terminee" or a["message"]:
            suite = f" : {texte(a['message'])}" if a["message"] else "."
            limites.append(
                f"{OUTILS.get(a['outil'], a['outil'])} sur « {texte(noms.get(str(a['preuve_id'])))}"
                f" », {ETATS[a['etat']]}{suite}"
            )
    sans_avis = sum(x["propose"] and not x["avis"] for x in liens)
    if sans_avis:
        limites.append(f"{sans_avis} lien(s) proposé(s) entre preuves n'ont reçu aucun avis.")
    if any(p["absentes"] for p in phrases):
        limites.append(
            "Des phrases contiennent des valeurs qui ne sont pas telles quelles dans leurs"
            " constats. Elles sont signalées sous chaque phrase."
        )
    return limites + [
        "Les outils ne voient pas tout : l'absence d'un constat ne prouve pas l'absence d'un fait.",
        "Les dates viennent des machines analysées, corrigées seulement si leur décalage a été"
        " déclaré.",
        "Ce rapport interne présente des constats techniques. Ce n'est pas une expertise"
        " judiciaire.",
    ]


def _constat(c: dict, numero: int, affaire: dict) -> str:
    preuve = next((p for p in affaire["preuves"] if p["id"] == str(c["preuve_id"])), {})
    lignes = []
    if c["date"]:
        date = instant(c["date"])
        if c["type_date"]:
            date += f" ({texte(c['type_date'].replace('_', ' '))})"
        if c["date"] != c["date_origine"]:
            date += f"<small>Heure d'origine : {instant(c['date_origine'])}</small>"
        lignes.append(["Date", date])
    lignes += [
        [texte(k.replace("_", " ")), texte(v)]
        for k, v in c["donnees"].items()
        if v not in (None, "", [], {})
    ]
    sources = ", ".join(f"{s['fichier']} ligne {s['ligne']}" for s in c["sources"][:10])
    if len(c["sources"]) > 10:
        sources += f" et {len(c['sources']) - 10} autres"
    outil = f"{OUTILS.get(c['outil'], c['outil'])} {c['version']}"
    lignes += [
        ["Sortie brute", texte(sources)],
        ["Analyse", f"{texte(outil)}, constat {c['numero']}, manifeste"
                    f" <code>{texte(c['sha256_manifeste'])}</code>"],
        ["Copie de travail", f"<code>{c['copie_id']}</code>"],
        ["Original", f"{texte(preuve.get('nom'))}, SHA-256"
                     f" <code>{texte(preuve.get('sha256'))}</code>"],
    ]  # fmt: skip
    titre = TYPES.get(c["type"], c["type"])
    corps = "".join(f'<tr><th scope="row">{k}</th><td>{v}</td></tr>' for k, v in lignes)
    return (
        f'<section class="constat" id="c{numero}"><h3>C{numero}. {texte(titre)}</h3>'
        f"<table><tbody>{corps}</tbody></table></section>"
    )


def _lien(x: dict, noms: dict) -> list[str]:
    sources = "<br>".join(
        f"{texte(noms.get(str(s['preuve_id'])))}, {OUTILS.get(s['outil'], s['outil'])} :"
        f" constat(s) {', '.join(map(str, s['numeros'][:5]))}"
        + (f" et {s['nombre'] - 5} autres" if s["nombre"] > 5 else "")
        for s in x["sources"]
    )
    avis = x["avis"]
    note = " <strong>Le lien a changé depuis cet avis.</strong>" if avis["change"] else ""
    return [
        f"{GENRES[x['genre']]}<br><code>{texte(x['valeur'])}</code>", sources,
        f"{texte(avis['motif'])}<small>{_personne(avis['acteur'])},"
        f" {instant(avis['date_utc'])}</small>{note}",
    ]  # fmt: skip


def compter_envois(journal: list[dict]) -> int:
    return sum(e["action"] == "assistant_envoi" for e in journal)


def _part_de_l_ia(phrases: list[dict], envois: int) -> str:
    if not envois:
        return "<p>Aucune IA n'a servi à écrire ce rapport.</p>"
    reprises = sum(p["proposee_par_ia"] for p in phrases)
    return (
        f"<p>Des constats ont été envoyés à une IA extérieure ({envois} fois, au journal)."
        f" {reprises} phrase(s) de ce rapport partent de ses propositions, relues et inscrites par"
        " une personne.</p>"
    )


def rediger(
    affaire: dict, phrases: list[dict], analyses: list[dict], liens: list[dict], *,
    date: datetime, envois_ia: int, validation: dict | None = None,
) -> str:  # fmt: skip
    """Le rapport entier. Sans `validation`, il est marqué comme brouillon."""
    reperes: dict[tuple[str, int], int] = {}
    cites = []
    for p in phrases:
        for c in p["constats"]:
            if cle(c) not in reperes:
                reperes[cle(c)] = len(reperes) + 1
                cites.append(c)
    if validation:
        etat = (
            f'<p class="etat">Rapport n° {validation["numero"]}, validé par'
            f" {texte(validation['nom'])} le {instant(date)}. Motif : {texte(validation['motif'])}"
            "</p>"
        )
    else:
        etat = (
            f'<p class="etat brouillon">BROUILLON du {instant(date)}, non validé. Ne pas'
            " diffuser.</p>"
        )
    reference = texte(affaire["reference"])
    if affaire.get("essai"):
        etat = (
            '<p class="etat brouillon">AFFAIRE D\'ESSAI, sur des données publiques ou fictives.'
            " Ce rapport ne vaut pas pour une enquête.</p>"
        ) + etat
    parties = [
        f"<h1>{texte(affaire['intitule'])}</h1><p>Affaire {reference}, ouverte le"
        f" {instant(affaire.get('creee_le'))} par {_personne(affaire.get('responsable', ''))}.</p>",
        etat,
        "<p>Chaque phrase renvoie à un ou plusieurs constats (C1, C2…). Chaque constat est repris"
        " à la fin avec l'outil qui l'a produit, la copie lue et l'empreinte de l'original.</p>",
        _part_de_l_ia(phrases, envois_ia),
    ]
    for nature, titre in NATURES.items():
        lignes = [_phrase(p, reperes) for p in phrases if p["nature"] == nature]
        if lignes:
            parties.append(f'<h2>{titre}</h2><ol class="phrases">{"".join(lignes)}</ol>')
    noms = {p["id"]: p["nom"] for p in affaire["preuves"]}
    confirmes = [x for x in liens if x["avis"] and x["avis"]["decision"] == "confirme"]
    if confirmes:
        parties.append(
            "<h2>Liens confirmés entre les preuves</h2>"
            + _tableau(["Élément commun", "Preuves", "Avis"], [_lien(x, noms) for x in confirmes])
        )
    limites = "".join(f"<li>{x}</li>" for x in _limites(affaire, analyses, phrases, liens))
    parties.append(f"<h2>Limites</h2><ul>{limites}</ul>")
    parties.append("<h2>Preuves examinées</h2>" + _tableau(
        ["Preuve", "Reçue", "Empreinte SHA-256 de l'original"],
        [[f"{texte(p['nom'])}<small>{texte(p.get('nature', ''))}</small>"
          + (f"<small>Extraite de {texte(noms.get(p['origine_id']))}</small>"
             if p.get("origine_id") else ""),
          f"{instant(p.get('recue_le'))}<small>{texte(p.get('remettant', ''))}</small>",
          f"<code>{texte(p.get('sha256', ''))}</code>"] for p in affaire["preuves"]],
    ))  # fmt: skip
    parties.append("<h2>Analyses</h2>" + _tableau(
        ["Outil", "Preuve", "État", "Empreinte du manifeste"],
        [[f"{OUTILS.get(a['outil'], a['outil'])} {texte(a['version'])}",
          texte(noms.get(str(a["preuve_id"]))),
          f"{ETATS[a['etat']]}<small>{instant(a['finie_le'])}</small>",
          f"<code>{texte(a['sha256_manifeste'] or '')}</code>"] for a in analyses],
    ))  # fmt: skip
    if cites:
        parties.append("<h2>Constats cités</h2>")
        parties += [_constat(c, n, affaire) for n, c in enumerate(cites, 1)]
    return (
        '<!DOCTYPE html>\n<html lang="fr"><head><meta charset="utf-8">'
        # Rien ne s'exécute et rien ne se charge, même si une valeur hostile passait.
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\';'
        " style-src 'unsafe-inline'\">"
        f"<title>Rapport {reference}</title><style>{STYLE}</style></head>"
        f"<body>{''.join(parties)}</body></html>\n"
    )


def lister_analyses(conn: psycopg.Connection, affaire_id: UUID | str) -> list[dict]:
    return (
        conn.cursor(row_factory=dict_row)
        .execute(
            "SELECT id, preuve_id, outil, version, etat, message, finie_le, sha256_manifeste"
            " FROM noyau.analyse WHERE affaire_id = %s ORDER BY demandee_le",
            (affaire_id,),
        )
        .fetchall()
    )
