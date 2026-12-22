import json
import os
import subprocess
import sys


def test_parcours_complet(tmp_path, dsn):
    for nom in ("coffre", "copies", "scelles"):
        (tmp_path / nom).mkdir()
    cles = tmp_path / "cles"
    env = os.environ | {
        "FORENSICX_BASE": dsn,
        "FORENSICX_COFFRE": str(tmp_path / "coffre"),
        "FORENSICX_COPIES": str(tmp_path / "copies"),
        "FORENSICX_SCELLES": str(tmp_path / "scelles"),
        "FORENSICX_CLE_COFFRE": str(cles / "coffre.cle"),
        "FORENSICX_CLE_SCELLE": str(cles / "scelle.cle"),
        "FORENSICX_CLE_SCELLE_PUBLIQUE": str(cles / "scelle.pub"),
    }

    def lancer(*args, code=0):
        r = subprocess.run(
            [sys.executable, "-c", "from forensicx_registre.cli import principal; principal()"]
            + [str(a) for a in args],
            env=env, capture_output=True, text=True,
        )  # fmt: skip
        assert r.returncode == code, r.stdout + r.stderr
        return r

    def deposer(contenu, code=0, *options):
        source = tmp_path / "source.raw"
        source.write_bytes(contenu)
        return lancer(
            "deposer", affaire, source, "--acteur", "gardien", "--nature", "mémoire",
            "--remettant", "Awa Test", "--lieu", "Dakar", "--methode", "test", "--motif", "test",
            "--autorisation", "TEST", "--recue-le", "2026-12-01T09:30:00+00:00",
            "--conserver-jusqu-au", "2027-12-01", *options, code=code,
        )  # fmt: skip

    lancer("creer-cles", cles)
    lancer("creer-base")
    assert "existe déjà" in lancer("creer-base", code=1).stderr
    affaire = lancer(
        "ouvrir-affaire", "--acteur", "gardien", "--reference", "T-1", "--intitule", "Test",
        "--responsable", "R. Test",
    ).stdout.strip()  # fmt: skip

    preuve = deposer(b"un").stdout.strip()
    assert "Incident" in deposer(b"deux", 1, "--sha256", "0" * 64).stderr
    lancer("verifier", preuve, "--acteur", "gardien")
    copie = lancer("copier", preuve, "--acteur", "a", "--motif", "test").stdout.strip()
    lancer("detruire-copie", copie, "--acteur", "a", "--motif", "fin")
    lancer("sceller")
    assert "Aucune anomalie" in lancer("controler", "--complet").stdout
    assert len(json.loads(lancer("exporter", affaire).stdout)) == 6

    (tmp_path / "scelles").rename(tmp_path / "debranche")
    assert "PAS scellée" in deposer(b"trois").stderr
    assert "scelles_absents" in lancer("controler", code=2).stdout
