"""Ce que des règles tirent d'une question sans modèle : les dates, et le texte exact à chercher."""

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
# « du 11 au 12 mars 2026 » : le premier jour n'a ni mois ni année.
PLAGE = re.compile(rf"du ({JOUR})(?:\s+({'|'.join(MOIS)}))? au (?={JOUR}\s|\d)")
HEURE = r"(\d{1,2})\s?(?:h|heures?|:)\s?(\d{2})?(?!\d)"
HEURES = re.compile(rf"(?:entre|de)\s+{HEURE}\s+(?:et|a)\s+{HEURE}")
UNE_HEURE = re.compile(rf"\b(avant|apres|depuis|a partir de|jusqu'a)\s+{HEURE}")
BORNE = re.compile(r"\b(avant|apres|depuis|a partir|jusqu'au)\b[^0-9]*$")
# Un mot ordinaire dit le type ou rien. Il ne se cherche pas tel quel dans les résultats.
ORDINAIRES = frozenset("""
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
""".split())
VIDES = frozenset("""
l d le la les un une des du de et ou en au aux ce ces cet cette sa ses son leur leurs notre nos
par pour sur dans avec sans vers chez qui que quoi dont il elle on ils elles se est sont etait
a y ne pas plus tres
""".split())
EXACT = re.compile(r"«\s*([^»]+?)\s*»|\"([^\"]+)\"|(\S*[\w-][.\\/@_:$][\w-]\S*|\S*\d\S*)")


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


def mots(question: str, proposes: str) -> str:
    """Un nom de fichier, une adresse ou un numéro se lit dans la question ; sinon, le mot du
    modèle, s'il est bien dans la question et n'est pas un mot ordinaire."""
    exact = EXACT.search(question)
    if exact:
        return (exact[1] or exact[2] or exact[3]).strip(" .,;:?!()'\"")
    gardes = [m for m in proposes.split() if not ordinaire(m)]
    texte = " ".join(gardes)
    return texte if texte and simplifier(texte) in simplifier(question) else ""
