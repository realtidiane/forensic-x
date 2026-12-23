"""Mesure un modèle local sur un rôle étroit : changer une question en recherche.

    python3 mesurer_questions.py MODELE questions.json sortie.json [PARTIE [regles]]

Avec « regles », recherche.py lit les dates et les textes exacts ; le modèle ne choisit que le type
et, au besoin, un nom propre. PARTIE : reglage, mesure ou mesure_2 (voir questions.json).

Le modèle ne reçoit que la question de l'analyste, jamais une preuve. Il ne rend que des filtres :
une erreur montre de mauvais résultats, elle n'affirme rien."""

import json
import sys
import time

from mesurer import demander
from recherche import dates, mots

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
    "fichier_disque": "fichiers et dossiers présents ou effacés sur le disque",
    "modification_fichier": "dates de modification des fichiers",
    "changement_fichier": "fichiers créés, renommés ou effacés, notés par Windows",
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
CONSIGNE = """Tu changes la question d'un enquêteur en recherche dans une base. Tu ne réponds pas \
à la question.

- « types » : le ou les types de résultats à montrer. Liste vide si la question vaut pour tout.
- « mots » : le texte exact à chercher (nom de fichier, adresse, compte, numéro), sinon "". Un seul, \
recopié de la question. N'y mets pas un mot qui ne fait que dire le type.
- « du » et « au » : début compris et fin exclue, au format AAAA-MM-JJTHH:MM, sinon null. Un jour \
entier va de 00:00 à 00:00 le lendemain.

Types :
""" + "\n".join(f"- {k} : {v}" for k, v in TYPES.items())
DATE = {
    "anyOf": [{"type": "null"}, {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$"}]
}
FORMAT = {
    "type": "object",
    "properties": {
        "types": {"type": "array", "maxItems": 4, "items": {"enum": list(TYPES)}},
        "mots": {"type": "string", "maxLength": 100}, "du": DATE, "au": DATE,
    },
    "required": ["types", "mots", "du", "au"],
}  # fmt: skip


CONSIGNE_REGLES = """Un enquêteur cherche dans une base de résultats. Tu choisis où chercher. Tu ne \
réponds pas à la question.

- « types » : le ou les types de résultats qui montrent la réponse, le plus précis d'abord. Souvent \
un seul. Liste vide si la question demande tout, toutes les traces, si une chose apparaît quelque \
part, ou parle d'une personne ou d'une adresse sans dire quel type de résultat.
- « nom » : le nom propre d'un logiciel, d'une attaque ou d'un compte écrit dans la question, sinon "".

Exemples :
- « Montre-moi ce qui concerne 203.0.113.24 » : types [], nom ""
- « Est-ce que rapport.pdf apparaît quelque part ? » : types [], nom ""
- « Tout ce qui s'est passé hier » : types [], nom ""
- « Quels sites a-t-il visités ? » : types ["visite_web"], nom ""
- « Qui est venu sur notre serveur web ? » : types ["visiteur_web"], nom ""
- « Alertes Emotet » : types ["alerte"], nom "Emotet"

Types :
""" + "\n".join(f"- {k} : {v}" for k, v in TYPES.items())
FORMAT_REGLES = {
    "type": "object",
    "properties": {
        "types": {"type": "array", "maxItems": 2, "items": {"enum": list(TYPES)}},
        "nom": {"type": "string", "maxLength": 60},
    },
    "required": ["types", "nom"],
}  # fmt: skip


def juste(attendu: dict, rendu: dict) -> bool:
    """Un type juste suffit s'il est attendu ; un type étranger à la question est une faute."""
    types = set(rendu["types"])
    return (
        (bool(types) and types <= set(attendu["types"]) if attendu["types"] else not types)
        and rendu["mots"].strip().lower() in attendu["mots"]
        and (rendu["du"], rendu["au"]) == (attendu["du"], attendu["au"])
    )


if __name__ == "__main__":
    modele, jeu, sortie = sys.argv[1:4]
    partie = sys.argv[4] if len(sys.argv) > 4 else "mesure"
    regles = sys.argv[5:] == ["regles"]
    with open(jeu, encoding="utf-8") as f:
        questions = json.load(f)[partie]
    resultats = []
    for q in questions:
        debut = time.time()
        r = demander({
            "model": modele, "stream": False, "think": False, "format": FORMAT_REGLES if regles else FORMAT,
            "options": {"temperature": 0, "num_ctx": 4096, "num_predict": 200, "num_thread": 4},
            "messages": [{"role": "system", "content": CONSIGNE_REGLES if regles else CONSIGNE},
                         {"role": "user", "content": q["question"]}],
        })  # fmt: skip
        try:
            rendu = json.loads(r["message"]["content"])
            if regles:
                du, au, reste = dates(q["question"])
                rendu = {"types": rendu["types"], "mots": mots(reste, rendu["nom"]), "du": du,
                         "au": au}  # fmt: skip
            bon = juste(q, rendu)
        except (ValueError, KeyError):
            rendu, bon = r["message"]["content"][:300], False
        resultats.append({"question": q["question"], "secondes": round(time.time() - debut),
                          "juste": bon, "rendu": rendu})  # fmt: skip
        print(json.dumps(resultats[-1], ensure_ascii=False), flush=True)
    print(modele, sum(r["juste"] for r in resultats), "justes sur", len(resultats))
    with open(sortie, "w", encoding="utf-8") as f:
        json.dump(resultats, f, ensure_ascii=False, indent=1)
