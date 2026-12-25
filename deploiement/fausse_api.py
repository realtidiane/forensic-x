"""Répond comme l'API de Gemini, pour essai.sh. Ne comprend rien : elle rend trois phrases fixes."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

PHRASES = [
    {"texte": "Un premier constat a été relevé dans « preuve 1 ».", "constats": ["C1"]},
    # Ce que ferait un modèle trompé par un texte piégé : une adresse qu'aucun constat ne contient.
    {"texte": "Le poste a joint 198.51.100.66.", "constats": ["C2"]},
    {"texte": "Un constat que personne n'a envoyé.", "constats": ["C99"]},
]


class FausseApi(BaseHTTPRequestHandler):
    def do_POST(self):
        corps = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        juste = (
            self.headers["x-goog-api-key"] == "cle-factice-des-essais"
            and self.path == "/v1beta/models/gemini-3.8-flash:generateContent"
            and corps["store"] is False
            and "C2 : " in corps["contents"][0]["parts"][0]["text"]
        )
        texte = json.dumps({"phrases": PHRASES}, ensure_ascii=False)
        reponse = {
            "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": texte}]}}],
            "usageMetadata": {"promptTokenCount": 1000, "totalTokenCount": 1200},
        }
        contenu = json.dumps(reponse).encode()
        self.send_response(200 if juste else 400)
        self.send_header("Content-Length", str(len(contenu)))
        self.end_headers()
        self.wfile.write(contenu)


HTTPServer(("0.0.0.0", 9000), FausseApi).serve_forever()  # noqa: S104
