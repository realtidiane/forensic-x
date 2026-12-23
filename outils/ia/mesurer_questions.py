"""Mesure un modèle local sur un rôle étroit : changer une question en recherche.

    uv run --project noyau python outils/ia/mesurer_questions.py \\
        MODELE outils/ia/questions.json sortie.json [PARTIE [regles]]

Avec « regles », le noyau lit les dates et les textes exacts ; le modèle ne choisit que le type et,
au besoin, un nom propre. PARTIE : reglage, mesure ou mesure_2 (voir questions.json).

Le modèle ne reçoit que la question de l'analyste, jamais une preuve. Il ne rend que des filtres :
une erreur montre de mauvais résultats, elle n'affirme rien."""

import json
import sys
import time

from mesurer import demander

from forensicx_noyau.question import CONSIGNE as CONSIGNE_REGLES
from forensicx_noyau.question import FORMAT as FORMAT_REGLES
from forensicx_noyau.question import TYPES, dates, mots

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
