import os
import time

from conftest import AFFAIRE, COPIE


def lire(client, secret="secret-administration"):
    r = client.get("/interne/administration/etat", headers={"X-Forensicx-Secret": secret})
    assert r.status_code == 200, r.text
    return {m["outil"]: m for m in r.json()["moteurs"]}, r.text


def test_secret_exige(client):
    for secret in ("", "secret", "faux"):
        r = client.get("/interne/administration/etat", headers={"X-Forensicx-Secret": secret})
        assert r.status_code == 401


def test_moteurs(client, analyses, analyse, suivi, repondre):
    signe = analyses / "zeek" / "resultats" / ".vivant"
    signe.touch()
    vieux = analyses / "plaso" / "resultats" / ".vivant"
    vieux.touch()
    os.utime(vieux, (time.time() - 120,) * 2)
    # Un moteur piégé ne fait pas lire la date d'un autre fichier.
    (analyses / "web" / "resultats" / ".vivant").symlink_to("/absent")
    (analyses / "hayabusa" / "resultats" / ".prepare").touch()

    moteurs, texte = lire(client)
    assert len(moteurs) == 10
    assert moteurs["zeek"]["vie"] == "pret"
    assert moteurs["hayabusa"]["vie"] == "prepare"
    assert moteurs["plaso"]["vie"] == moteurs["suricata"]["vie"] == "muet"
    assert moteurs["volatility"]["en_attente"] == 1
    assert moteurs["volatility"]["plus_ancienne"]
    for prive in (AFFAIRE, COPIE, analyse, "essai"):
        assert str(prive) not in texte

    repondre(etat="en_cours")
    suivi.avancer()
    assert lire(client)[0]["volatility"]["vie"] == "occupe"
    repondre(etat="echouee", message="non")
    suivi.avancer()
    volatility = lire(client)[0]["volatility"]
    assert (volatility["en_cours"], volatility["echouees"]) == (0, 1)
    assert volatility["derniere_fin"]
