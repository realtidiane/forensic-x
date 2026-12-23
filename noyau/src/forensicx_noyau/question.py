"""Change une question en français en recherche.

Des règles lisent les dates et le texte exact à chercher. Un modèle local, s'il est installé,
choisit seulement où chercher. Il ne reçoit que la question, jamais une preuve, et l'analyste
voit et corrige la recherche. Mesures : docs/plans/2026-12-23-ia-questions.md."""

import json
import logging
import re
import threading
import unicodedata
from datetime import datetime, timedelta

import httpx2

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

TYPES = {
    "alerte": "alertes des règles de détection",
    "programme_examine": "fiche d'un fichier suspect examiné",
    "regle_yara": "règles YARA qui ont reconnu un fichier",
    "capacite": "ce qu'un programme sait faire",
    "texte_programme": "textes trouvés dans un programme",
    "visiteur_web": "visiteurs de notre serveur web",
    "requete_web": "requêtes reçues par notre serveur web",
    "evenement": "événements des journaux Windows",
    "processus": "programmes en cours, lus en mémoire, avec leur PID",
    "connexion": "connexions réseau lues en mémoire",
    "zone_executable": "code injecté ou caché en mémoire",
    "systeme": "version de Windows lue en mémoire",
    "fichier_disque": "fichiers et dossiers présents sur le disque",
    "modification_fichier": "fichiers dont le contenu a été modifié",
    "changement_fichier": "fichiers effacés, supprimés, renommés ou créés",
    "tache_planifiee": "tâches planifiées",
    "visite_web": "pages visitées avec le navigateur du poste",
    "telechargement_web": "fichiers téléchargés avec le navigateur",
    "execution_programme": "programmes lancés sur le poste, et combien de fois",
    "demarrage_automatique": "programmes qui démarrent avec Windows",
    "service_windows": "services Windows",
    "compte_windows": "comptes d'utilisateur du poste",
    "peripherique_usb": "clés et disques USB branchés",
    "saisie_windows": "ce que l'utilisateur a tapé ou cherché dans Windows",
    "reglage_windows": "réglages : nom de l'ordinateur, version, fuseau",
    "machine": "machines vues sur le réseau",
    "adresse_externe": "adresses d'Internet avec lesquelles le réseau a échangé",
    "echange_web": "pages web demandées, vues sur le réseau",
    "nom_demande": "noms de domaine demandés (DNS)",
    "certificat": "certificats de sécurité vus sur le réseau",
    "fichier": "fichiers transférés, vus sur le réseau",
    "flux": "connexions vues sur le réseau",
}  # fmt: skip
CONSIGNE = """Un enquêteur cherche dans une base de résultats. Tu choisis où chercher. Tu ne \
réponds pas à la question.

- « types » : le ou les types de résultats qui montrent la réponse, le plus précis d'abord. \
Souvent un seul. Liste vide si la question demande tout, toutes les traces, si une chose \
apparaît quelque part, ou parle d'une personne ou d'une adresse sans dire quel type de résultat.
- « nom » : le nom propre d'un logiciel, d'une attaque ou d'un compte écrit dans la question, \
sinon "".

Exemples :
- « Montre-moi ce qui concerne 203.0.113.24 » : types [], nom ""
- « Est-ce que rapport.pdf apparaît quelque part ? » : types [], nom ""
- « Tout ce qui s'est passé hier » : types [], nom ""
- « Toutes les traces de « notes.txt » » : types [], nom ""
- « Quels sites a-t-il visités ? » : types ["visite_web"], nom ""
- « Qui est venu sur notre serveur web ? » : types ["visiteur_web"], nom ""
- « Alertes Emotet » : types ["alerte"], nom "Emotet"

Types :
""" + "\n".join(f"- {k} : {v}" for k, v in TYPES.items())
FORMAT = {
    "type": "object",
    "properties": {
        "types": {"type": "array", "maxItems": 2, "items": {"enum": list(TYPES)}},
        "nom": {"type": "string", "maxLength": 60},
    },
    "required": ["types", "nom"],
}  # fmt: skip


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


class Occupe(Exception):
    """Le modèle répond déjà à quelqu'un."""


class Assistant:
    """Le modèle local. Sans adresse, il n'est pas installé et tout le reste marche."""

    def __init__(self, client: httpx2.Client | None, modele: str = ""):
        self._client, self._modele, self._verrou = client, modele, threading.Lock()

    @property
    def installe(self) -> bool:
        return self._client is not None

    def choisir(self, question: str) -> dict | None:
        """Les types de résultats et un nom propre, ou None si le modèle n'a pas su répondre."""
        if not self._verrou.acquire(blocking=False):
            raise Occupe
        try:
            r = self._client.post("/api/chat", json={
                "model": self._modele, "stream": False, "think": False, "format": FORMAT,
                "options": {"temperature": 0, "num_ctx": 4096, "num_predict": 200,
                            "num_thread": 4},
                "messages": [{"role": "system", "content": CONSIGNE},
                             {"role": "user", "content": question}],
            })  # fmt: skip
            r.raise_for_status()
            rendu = json.loads(r.json()["message"]["content"])
            types = [t for t in rendu["types"] if t in TYPES]
            return {"types": types, "nom": str(rendu["nom"])}
        except (httpx2.HTTPError, ValueError, KeyError, TypeError) as e:
            # Jamais la question elle-même : elle peut nommer une personne.
            logging.warning("L'assistant n'a pas répondu : %s", type(e).__name__)
            return None
        finally:
            self._verrou.release()

    def liberer(self) -> None:
        """Rend la mémoire du modèle avant une analyse. Un échec n'empêche pas l'analyse."""
        if self._client is None:
            return
        try:
            self._client.post("/api/generate", json={"model": self._modele, "keep_alive": 0},
                              timeout=3)  # fmt: skip
        except httpx2.HTTPError as e:
            logging.warning("La mémoire de l'assistant n'est pas rendue : %s", type(e).__name__)


def traduire(question: str, choix: dict | None) -> dict:
    """La recherche proposée. Sans modèle, l'analyste choisit lui-même où chercher."""
    du, au, reste = dates(question)
    return {
        "types": choix["types"] if choix else [],
        "recherche": mots(reste, choix["nom"] if choix else ""),
        "debut": du, "fin": au,
    }  # fmt: skip
