"""Change une question en français en recherche, par des règles fixes, sans modèle.

L'analyste voit la recherche et la corrige. Des modèles locaux ont été mesurés, aucun n'est retenu :
docs/plans/2026-12-23-ia-questions.md."""

import re
import unicodedata
from datetime import datetime, timedelta

MOIS = {
    m: i for i, m in enumerate(
        ("janvier", "fevrier", "mars", "avril", "mai", "juin", "juillet", "aout", "septembre",
         "octobre", "novembre", "decembre"), 1)
}  # fmt: skip
JOUR = r"(?:\d{1,2}|1er)"
DATE = re.compile(
    rf"({JOUR})\s+({'|'.join(MOIS)})\s+(\d{{4}})|(\d{{1,2}})/(\d{{1,2}})/(\d{{4}})"
    r"|(\d{4})-(\d{2})-(\d{2})"
)
# « du 11 au 12 mars 2026 », « entre le 1er et le 3 avril 2026 » : le premier jour n'a pas d'année.
PLAGE = re.compile(
    rf"(?:du|entre le) ({JOUR})(?:\s+({'|'.join(MOIS)}))? (?:au|et(?: le)?) (?={JOUR}\s|\d)"
)
HEURE = r"(\d{1,2})\s?(?:h|heures?|:)\s?(\d{2})?(?!\d)"
HEURES = re.compile(rf"(?:entre|de)\s+{HEURE}\s+(?:et|a)\s+{HEURE}")
UNE_HEURE = re.compile(rf"\b(avant|apres|depuis|a partir de|jusqu'a)\s+{HEURE}")
BORNE = re.compile(r"\b(avant|apres|depuis|a partir|jusqu'au)\b[^0-9]*$")
# Un mot ordinaire dit le type ou rien. Il ne se cherche pas tel quel dans les résultats.
ORDINAIRES = frozenset(
    """
a accede acces active activite adresse affaire alerte application apparait appel arrete attaquant
attaque au autre avec branche cache capable certificat chaque cherche chose cle code combien
compte connecte connexion consulte contacte contenu copie cours cree creation dans date de
debut declenche dehors demande demarrage demarre dernier derniere detecte detection disque domaine
dossier du echange efface element empreinte en enquete entre envoye est evenement examine execute
executable existe exterieur explorateur externe faire fait fenetre fichier fois frappe gravite
grave haute heure historique identifie important incident information injecte inconnu inscrit
installe interne internet journal journaux jour lance lancement langue le les liste logiciel
machine malveillant matin materiel memoire message moment montre mot navigateur navigue nom nombre
nuit numero ordinateur ou ouvert page par passe personne peripherique pid pirate planifie port
poste premier present processus programme propriete que quel question qui recherche recent recu
regle reglage renomme reponse requete reseau resultat retrouve sait savoir securite serveur service
session site soir son sous-domaine stockage sujet supprime sur suspect systeme tache tape
telecharge telechargement temps texte tourne tout trace transfere trouve type usb utilisateur
utilise version vers visite visiteur voir vu web windows zone fuseau horaire automatique
automatiquement seul bizarre dangereux capacite malware virus
""".split()
)
VIDES = frozenset(
    """
l d le la les un une des du de et ou en au aux ce ces cet cette sa ses son leur leurs notre nos
par pour sur dans avec sans vers chez qui que quoi dont il elle on ils elles se est sont etait
a y ne pas plus tres
""".split()
)
EXACT = re.compile(r"«\s*([^»]+?)\s*»|\"([^\"]+)\"|(\S*[\w-][.\\/@_:$][\w-]\S*|\S*\d\S*)")

# Où chercher : la première expression présente l'emporte, sur la question sans accent. Rien ne
# convient : on cherche partout, car un type de trop cacherait la réponse.
INDICES = [
    (type_, re.compile(rf"\b(?:{mots_})\b"))
    for type_, mots_ in (
        ("regle_yara", r"yara"),
        ("alerte", r"alertes?"),
        ("capacite", r"capacites?|techniques?|(sait|peut|sache) faire|chiffrement"),
        ("texte_programme", r"textes? .*(programme|binaire|lisible)s?|chaines? de caracteres"),
        (
            "courriel",
            r"(courriel|mail|e-mail|email)s?|messagerie|outlook|boites? (mail|aux lettres)",
        ),
        (
            "appel",
            r"appels? (telephoniques?|recus?|emis|manques?|entrants?|sortants?)",
        ),
        ("message", r"sms|mms|whatsapp|messages? (envoye|recu|ecrit)s?|conversations?"),
        ("contact", r"contacts?|carnets? d'adresses|repertoires? telephoniques?"),
        ("corbeille", r"corbeille"),
        ("fichier_en_ligne", r"google drive|dropbox|onedrive|icloud|stockages? en ligne|cloud"),
        (
            "programme_installe",
            r"(programmes?|logiciels?) .*installes?|installe\w* .*(programme|logiciel)s?",
        ),
        (
            "fichier_ouvert",
            r"(fichiers?|dossiers?|documents?) .*(ouvert|consulte)\w*"
            r"|ouvert\w* .*(fichier|dossier|document)s?",
        ),
        ("zone_executable", r"(code|memoire) .*(injecte|cache|executable)|injecte"),
        ("tache_planifiee", r"taches?"),
        ("service_windows", r"services?"),
        (
            "demarrage_automatique",
            r"demarre\w* (tout seul|avec)|demarrage|se (re)?lance\w*(-t-il)? (au|a chaque|avec)",
        ),
        ("certificat", r"certificats?"),
        ("peripherique_usb", r"usb|cles? .*branchees?|peripheriques?"),
        ("evenement", r"evenements?"),
        ("nom_demande", r"dns|noms? de domaine|domaines? .*(demande|contacte|appele|resolu)\w*"),
        ("visiteur_web", r"(visiteurs?|visite) .*(site|serveur)|(site|serveur).* visiteurs?"),
        ("requete_web", r"requetes?|(notre|nos) (site|serveur)s?"),
        ("telechargement_web", r"telecharge\w*|navigateur .*recuperer"),
        (
            "visite_web",
            r"(sites?|pages?) .*(visite|consulte|navigateur|alle)\w*|consulte\w*|navigateur",
        ),
        (
            "saisie_windows",
            r"tape\w*|recherches? .*(tapee|faite|windows)s?|(a|a-t-(il|elle|on)) .*cherche",
        ),
        (
            "changement_fichier",
            r"(fichiers?|dossiers?|documents?) .*(cree|disparu|detruit)\w*"
            r"|(efface|supprime|renomme)\w*",
        ),
        ("modification_fichier", r"fichiers? .*(modifie|contenu a change)\w*"),
        ("processus", r"processus|pid|programmes? .*en memoire"),
        ("connexion", r"(connexions?|communiqu\S*) .*memoire|memoire .*connexions?"),
        ("fichier", r"(fichiers?|executables?|documents?) .*reseau"),
        ("adresse_externe", r"adresses? (d'internet|etrangeres?|externes?)"),
        ("machine", r"(machines?|ordinateurs?) .*reseau"),
        ("flux", r"connexions?|trafic|flux"),
        ("compte_windows", r"comptes?|utilisateurs du|a utilise cet"),
        (
            "reglage_windows",
            r"version de windows|fuseau|nom (de l'ordinateur|du poste|de la machine)",
        ),
        (
            "execution_programme",
            r"(programmes?|logiciels?).* (execute|lance|ouvert)\w*|ete (lance|execute)\w*",
        ),
        ("fichier_disque", r"(fichiers?|documents?|est) .*disque"),
        ("document", r"documents?|fichiers? (word|excel|powerpoint|pdf)|photos?"),
    )
]
# Un nom propre se reconnaît à sa majuscule, ou à sa place dans la phrase.
SIGLES = frozenset("windows usb dns rdp yara att ck pid pc ip http https web internet".split())
MAJUSCULE = r"[A-Z][\w-]+"
NOM = re.compile(rf"(?<=\s)(?!(?:Windows|Internet)\b){MAJUSCULE}(?:\s{MAJUSCULE})*")
PLACE = re.compile(
    r"\b(?:contien(?:t|nent)|utilisent?|lancent?|nommee?s?|appelee?s?|sous le nom)\s+([\w-]{3,})"
    r"|^([\w-]{3,})\s+(?:a-t-(?:il|elle)|est-(?:il|elle))\b|\bfichiers?\s+(zip|rar|7z|exe|dll|pdf|docx?|xlsx?|ps1|bat|vbs|lnk|txt)\b",
    re.I,
)


def simplifier(texte: str) -> str:
    """Sans accent ni majuscule, sans changer la longueur."""
    return "".join(unicodedata.normalize("NFD", c)[0] for c in texte.replace("’", "'")).lower()


def dates(question: str) -> tuple[str | None, str | None, str]:
    """Début compris, fin exclue, et la question sans ce qui a été lu comme une date."""
    q = simplifier(question)
    trouvees = list(DATE.finditer(q))
    if not trouvees:
        return None, None, question
    morceaux = [m.span() for m in trouvees]
    try:
        jours = [_jour(m) for m in trouvees]
        premier, dernier = jours[0], jours[-1]
        borne = BORNE.search(q[: trouvees[0].start()])
        plage = PLAGE.search(q)
        if plage and plage.end() == trouvees[0].start():
            premier = premier.replace(
                day=_numero(plage[1]), month=MOIS.get(plage[2], premier.month)
            )
            if premier > dernier:  # du 30 au 2 du mois suivant
                premier = (dernier.replace(day=1) - timedelta(1)).replace(day=_numero(plage[1]))
            morceaux.append(plage.span())
            borne = None
        debut: datetime | None = premier
        fin: datetime | None = dernier + timedelta(1)
        heures, une = HEURES.search(q), UNE_HEURE.search(q)
        if heures:
            morceaux.append(heures.span())
            debut = premier + _heure(heures[1], heures[2])
            fin = dernier + _heure(heures[3], heures[4])
            if fin <= debut:
                fin += timedelta(1)
        elif une:
            morceaux.append(une.span())
            instant = premier + _heure(une[2], une[3])
            avant = une[1] in ("avant", "jusqu'a")
            debut, fin = (None, instant) if avant else (instant, None)
        elif borne and len(jours) == 1:
            if borne[1] == "avant":
                debut, fin = None, premier
            elif borne[1] == "jusqu'au":
                debut = None
            elif borne[1] == "apres":
                debut, fin = premier + timedelta(1), None
            else:
                fin = None
    except ValueError:
        return None, None, question
    reste = list(question)
    for a, b in morceaux:
        reste[a:b] = " " * (b - a)
    return _ecrire(debut), _ecrire(fin), "".join(reste)


def _numero(jour: str) -> int:
    return 1 if jour == "1er" else int(jour)


def _jour(m: re.Match) -> datetime:
    if m[1]:
        return datetime(int(m[3]), MOIS[m[2]], _numero(m[1]))
    if m[4]:
        return datetime(int(m[6]), int(m[5]), int(m[4]))
    return datetime(int(m[7]), int(m[8]), int(m[9]))


def _heure(h: str, m: str | None) -> timedelta:
    if int(h) > 24 or int(m or 0) > 59:
        raise ValueError
    return timedelta(hours=int(h), minutes=int(m or 0))


def _ecrire(instant: datetime | None) -> str | None:
    return instant and instant.strftime("%Y-%m-%dT%H:%M")


def ordinaire(mot: str) -> bool:
    m = simplifier(mot).strip("'.,;:!?()")
    m = re.sub(r"^(?:l|d|qu|s|n|c|j|jusqu)'", "", m)
    return not m or m in VIDES or any(
        f in ORDINAIRES for f in (m, m.rstrip("s"), m.rstrip("x"), re.sub(r"(ees?|es|e)$", "", m),
                                  re.sub(r"ees?$", "e", m), re.sub(r"(er|ent)$", "e", m))
    )  # fmt: skip


def mots(question: str) -> str:
    """Un nom de fichier, une adresse, un numéro ou un nom propre, recopié de la question. Dans le
    doute, rien : un mot de trop cacherait des résultats."""
    exact = EXACT.search(question)
    if exact:
        return (exact[1] or exact[2] or exact[3]).strip(" .,;:?!()'\"")
    for m in NOM.finditer(question):
        gardes = [n for n in m[0].split() if not ordinaire(n) and n.lower() not in SIGLES]
        if gardes:
            return " ".join(gardes)
    place = PLACE.search(question)
    mot = place and (place[1] or place[2] or place[3])
    return mot if mot and not ordinaire(mot) and mot.lower() not in SIGLES - {"http"} else ""


def traduire(question: str) -> dict:
    """La recherche proposée."""
    du, au, reste = dates(question)
    simple = simplifier(question)
    return {
        "types": next(([t] for t, indice in INDICES if indice.search(simple)), []),
        "recherche": mots(reste), "debut": du, "fin": au,
    }  # fmt: skip
