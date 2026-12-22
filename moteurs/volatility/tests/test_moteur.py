import hashlib
import json
import struct
import time
import uuid
from pathlib import Path

import pytest

from moteur_volatility import echange, moteur
from moteur_volatility.conversion import convertir
from moteur_volatility.echange import Dossiers, parcourir

IDENTIFIANT = str(uuid.uuid4())


@pytest.fixture
def d(tmp_path):
    dossiers = Dossiers(*(tmp_path / n for n in ("copies", "demandes", "resultats")))
    for dossier in vars(dossiers).values():
        dossier.mkdir()
    (dossiers.copies / "c1").mkdir()
    (dossiers.copies / "c1" / "m.raw").write_bytes(b"memoire")
    return dossiers


def demander(d, fichier="c1/m.raw", contenu=b"memoire", **champs):
    demande = {
        "version": 1, "fichier": fichier, "sha256": hashlib.sha256(contenu).hexdigest(),
    } | champs  # fmt: skip
    (d.demandes / f"{IDENTIFIANT}.json").write_text(json.dumps(demande))
    parcourir(d, moteur.Volatility().analyser)
    return json.loads((d.resultats / IDENTIFIANT / "etat.json").read_text())


@pytest.fixture
def faux_vol(monkeypatch):
    """Remplace Volatility : `reponses` associe une commande à son code et à sa sortie."""
    reponses = {c: (0, "[]", "") for c in moteur.COMMANDES}

    def lancer(commande, programme, arguments, dossier):
        code, sortie, erreur = reponses[commande]
        (dossier / f"{commande}.json").write_text(sortie)
        (dossier / f"{commande}.erreurs.txt").write_text(erreur)
        return {"nom": commande, "arguments": [], "code": code, "duree_s": 0}

    monkeypatch.setattr(moteur, "lancer", lancer)
    return reponses


def test_analyse_terminee(d, faux_vol):
    etat = demander(d)
    assert (etat["etat"], etat["essais"]) == ("terminee", 1)
    assert "une capture coupée ne se verrait pas" in etat["message"]
    resultat = d.resultats / IDENTIFIANT
    manifeste = json.loads((resultat / "manifeste.json").read_text())
    assert "constats.jsonl" in manifeste["sha256_sorties"]
    for nom, attendue in manifeste["sha256_sorties"].items():
        assert hashlib.sha256((resultat / nom).read_bytes()).hexdigest() == attendue


@pytest.mark.parametrize("fichier", ["../secret", "/etc/passwd", "c1/lien", "absent", "c1"])
def test_fichier_hors_des_copies(d, faux_vol, fichier, tmp_path):
    (tmp_path / "secret").write_bytes(b"memoire")
    (d.copies / "c1" / "lien").symlink_to(tmp_path / "secret")
    etat = demander(d, fichier)
    assert etat["etat"] == "echouee" and "introuvable" in etat["message"]


def test_copie_modifiee(d, faux_vol):
    etat = demander(d, contenu=b"autre")
    assert etat["etat"] == "echouee" and "diffère" in etat["message"]
    assert not (d.resultats / IDENTIFIANT / "constats.jsonl").exists()


@pytest.mark.parametrize("champs", [{"version": 2}, {"fichier": None}, {"sha256": None}])
def test_demande_invalide(d, faux_vol, champs):
    assert demander(d, **champs)["etat"] == "echouee"


def test_une_commande_echoue(d, faux_vol):
    faux_vol["windows.netscan"] = (1, "", "erreur")
    etat = demander(d)
    assert etat["etat"] == "partielle" and "windows.netscan" in etat["message"]


def test_sortie_tronquee(d, faux_vol):
    faux_vol["windows.pslist"] = (0, '[{"PID": 4', "")
    assert demander(d)["etat"] == "partielle"


def test_capture_non_reconnue(d, faux_vol):
    faux_vol["windows.info"] = (1, "", "Unsatisfied requirement kernel.symbol_table_name")
    etat = demander(d)
    assert etat["etat"] == "echouee" and "pas une mémoire Windows" in etat["message"]


def test_table_de_symboles_manquante(d, faux_vol):
    adresse = f"http://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/{'A1' * 16}1/ntkrnlmp.pdb"
    faux_vol["windows.info"] = (1, "", f"unable to access {adresse}\nkernel.symbol_table_name")
    message = demander(d)["message"]
    assert f"ajouter-symboles ntkrnlmp.pdb {'A1' * 16}-1 " in message


@pytest.mark.parametrize(("annonce", "etat"), [(5000, "partielle"), (4096, "terminee")])
def test_capture_coupee(d, faux_vol, annonce, etat):
    contenu = bytearray(b"PAGEDU64".ljust(4096, b"\0"))
    struct.pack_into("<Q", contenu, 0xFA0, annonce)
    (d.copies / "c1" / "m.raw").write_bytes(contenu)
    vu = demander(d, contenu=bytes(contenu))
    assert "ne se verrait pas" not in vu["message"]
    assert vu["etat"] == etat and ("il manque 904 octets" in vu["message"]) == (etat != "terminee")


def test_annulation(d, monkeypatch):
    """L'outil est arrêté et ses sorties inachevées sont effacées."""

    def analyser(copie, bruts):
        (d.demandes / f"{IDENTIFIANT}.annulation").touch()
        echange.lancer("lent", Path("/bin/sleep"), ["60"], bruts)

    monkeypatch.setattr(moteur.Volatility, "analyser", lambda self, *a: analyser(*a))
    debut = time.monotonic()
    assert demander(d)["etat"] == "annulee" and time.monotonic() - debut < 10
    assert not (d.resultats / IDENTIFIANT / "bruts").exists()
    assert not (d.resultats / IDENTIFIANT / "manifeste.json").exists()


def test_annulation_pendant_la_conversion(d, monkeypatch):
    """L'outil a fini, mais écrire ses constats peut durer plusieurs minutes."""

    def constats():
        for numero in range(5_000):
            if numero == 2_500:
                (d.demandes / f"{IDENTIFIANT}.annulation").touch()
            assert numero <= 3_001
            yield {"numero": numero}

    bilan = echange.Bilan("terminee", "", constats())
    monkeypatch.setattr(moteur.Volatility, "analyser", lambda *_: bilan)
    assert demander(d)["etat"] == "annulee"
    assert [p.name for p in (d.resultats / IDENTIFIANT).iterdir()] == ["etat.json"]


def test_etat_final_definitif(d, faux_vol):
    demander(d)
    faux_vol["windows.info"] = (1, "", "")
    parcourir(d, moteur.Volatility().analyser)
    assert json.loads((d.resultats / IDENTIFIANT / "etat.json").read_text())["etat"] == "terminee"


def test_reprise_apres_un_arret_puis_abandon(d, faux_vol):
    resultat = d.resultats / IDENTIFIANT
    (resultat / "bruts").mkdir(parents=True)
    (resultat / "bruts" / "reste.json").write_text("[")
    etat = resultat / "etat.json"
    etat.write_text(json.dumps({"etat": "en_cours", "message": "", "essais": 1}))
    vu = demander(d)
    assert (vu["etat"], vu["essais"]) == ("terminee", 2)
    assert not (resultat / "bruts" / "reste.json").exists()

    etat.write_text(json.dumps({"etat": "en_cours", "message": "", "essais": 2}))
    assert demander(d)["etat"] == "echouee"


def processus(pid, adresse, nom="a.exe", creation="2025-01-01T00:00:00+00:00", fin=None):
    return {
        "PID": pid, "PPID": 1, "ImageFileName": nom, "Offset(V)": adresse, "CreateTime": creation,
        "ExitTime": fin, "SessionId": 0, "Threads": 1, "Wow64": False,
    }  # fmt: skip


def test_pid_reutilise_et_processus_hors_liste():
    actif, ancien = processus(10, 100), processus(10, 200, "vieux.exe")
    constats = list(
        convertir(
            {
                "windows.pslist": [actif],
                "windows.psscan": [ancien, actif],
                "windows.cmdline": [{"PID": 10, "Args": "a.exe -x"}],
            }
        )
    )
    par_nom = {c["donnees"]["nom"]: c for c in constats}
    assert len(constats) == 2
    assert par_nom["a.exe"]["donnees"]["ligne_de_commande"] == "a.exe -x"
    assert [s["fichier"] for s in par_nom["a.exe"]["sources"]] == [
        "bruts/windows.pslist.json", "bruts/windows.cmdline.json", "bruts/windows.psscan.json",
    ]  # fmt: skip
    assert par_nom["vieux.exe"]["donnees"]["ligne_de_commande"] is None
    assert par_nom["vieux.exe"]["donnees"]["dans_la_liste_active"] is False
