"""Les IA extérieures que la plateforme sait joindre. Seul fichier à changer pour en ajouter une."""

import json
from dataclasses import dataclass


class Illisible(Exception):
    """La réponse ne contient pas de texte utilisable. Le message est pour la personne."""


class Gemini:
    nom, editeur = "Gemini", "Google"
    adresse = "https://generativelanguage.googleapis.com"

    def chemin(self, modele: str) -> str:
        return f"/v1beta/models/{modele}:generateContent"

    def entetes(self, cle: str) -> dict[str, str]:
        return {"x-goog-api-key": cle}

    def composer(
        self, modele: str, consigne: str, donnees: str, format_: dict, jetons: int
    ) -> bytes:
        """La demande exacte. Les données restent à part de la consigne ; aucun outil."""
        corps = {
            "systemInstruction": {"parts": [{"text": consigne}]},
            "contents": [{"role": "user", "parts": [{"text": donnees}]}],
            "generationConfig": {
                "maxOutputTokens": jetons,
                "thinkingConfig": {"thinkingLevel": "LOW"},
                "responseFormat": {"text": {"mimeType": "APPLICATION_JSON", "schema": format_}},
            },
            "store": False,
        }
        return json.dumps(corps, ensure_ascii=False).encode()

    def texte(self, reponse: bytes) -> str:
        try:
            candidat = (json.loads(reponse).get("candidates") or [{}])[0]
            fin = candidat.get("finishReason")
            if fin == "MAX_TOKENS":
                raise Illisible("sa réponse était trop longue")
            if fin != "STOP":
                raise Illisible("contenu refusé")
            return "".join(
                p.get("text", "") for p in candidat["content"]["parts"] if not p.get("thought")
            )
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
            raise Illisible("sa réponse est illisible") from e

    def jetons(self, reponse: bytes) -> tuple[int, int] | None:
        """Lus, puis écrits (réflexion comprise)."""
        try:
            usage = json.loads(reponse)["usageMetadata"]
            lus = int(usage["promptTokenCount"])
            return lus, int(usage["totalTokenCount"]) - lus
        except (ValueError, KeyError, TypeError):
            return None


@dataclass(frozen=True)
class Modele:
    nom: str
    fournisseur: Gemini
    prix_lu: float
    """Dollars par million de jetons, au plus haut prix annoncé."""
    prix_ecrit: float


# Des versions précises : un alias « latest » changerait de modèle sans que rien ne soit remesuré.
MODELES = {
    m.nom: m
    for m in (
        Modele("gemini-3.8-flash", Gemini(), 1.5, 7.5),
        Modele("gemini-3.5-flash-lite", Gemini(), 0.3, 2.5),
    )
}
