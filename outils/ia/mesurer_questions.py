"""Mesure les règles qui changent une question en recherche.

    uv run --project noyau python outils/ia/mesurer_questions.py [PARTIE]...

Les parties sont celles de questions.json ; toutes par défaut. La mesure des modèles locaux se
rejoue depuis le commit 766b560."""

import json
import sys
from pathlib import Path

from forensicx_noyau.question import traduire


def juste(attendu: dict, rendu: dict) -> bool:
    """Un type juste suffit s'il est attendu ; un type étranger à la question est une faute."""
    types = set(rendu["types"])
    return (
        (bool(types) and types <= set(attendu["types"]) if attendu["types"] else not types)
        and rendu["recherche"].lower() in attendu["mots"]
        and (rendu["debut"], rendu["fin"]) == (attendu["du"], attendu["au"])
    )


if __name__ == "__main__":
    jeu = json.loads(Path(__file__).with_name("questions.json").read_text(encoding="utf-8"))
    for partie in sys.argv[1:] or jeu:
        fautes = [q for q in jeu[partie] if not juste(q, traduire(q["question"]))]
        for q in fautes:
            print(partie, ":", q["question"], traduire(q["question"]))
        print(partie, len(jeu[partie]) - len(fautes), "justes sur", len(jeu[partie]))
