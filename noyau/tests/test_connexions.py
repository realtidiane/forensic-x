"""Une connexion inutilisée est abandonnée avant que le service d'en face ne la ferme, à 5 s."""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from forensicx_noyau.api import contexte_environnement


def test_une_vieille_connexion_ne_sert_plus(monkeypatch, tmp_path):
    connexions = []

    class Service(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            connexions.append(self.client_address)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"[]")

        def log_message(self, *_):
            pass

    secret = tmp_path / "secret"
    secret.write_text("secret")
    with ThreadingHTTPServer(("127.0.0.1", 0), Service) as serveur:
        threading.Thread(target=serveur.serve_forever, daemon=True).start()
        adresse = f"http://127.0.0.1:{serveur.server_port}"
        for nom, valeur in {
            "BASE": "", "REGISTRE": adresse, "ANALYSES": str(tmp_path),
            "SECRET_NOYAU": str(secret), "SECRET_ADMINISTRATION": str(secret),
        }.items():  # fmt: skip
            monkeypatch.setenv(f"FORENSICX_{nom}", valeur)
        client = contexte_environnement().registre._client
        for attente in (0, 2.5):
            client.get("/")
            time.sleep(attente)
        client.get("/")
        client.close()
        serveur.shutdown()
    premiere, deuxieme, troisieme = connexions
    assert premiere == deuxieme != troisieme
