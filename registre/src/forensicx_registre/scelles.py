"""Scellés : signatures de la tête du journal, conservées hors de la machine virtuelle."""

import base64
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import journal
from .erreurs import ErreurIntegrite, ErreurRegistre
from .journal import Anomalie


def _message(sequence: int, empreinte: str, cree_le: str) -> bytes:
    return f"forensicx-scelle-v1\n{sequence}\n{empreinte}\n{cree_le}".encode()


def verifier(conn: psycopg.Connection, dossier: Path, cle: Ed25519PublicKey) -> list[Anomalie]:
    """Compare le journal à tous les scellés externes, donc signale aussi un retour en arrière."""
    if not dossier.is_dir():
        return [Anomalie("scelles_absents", f"Dossier de scellés introuvable : {dossier}")]
    tete = conn.execute("SELECT max(sequence) FROM registre.entree_journal").fetchone()[0] or 0
    fichiers = sorted(dossier.glob("scelle-*.json"))
    if not fichiers and tete:
        return [Anomalie("scelles_absents", f"Aucun scellé dans {dossier}.")]
    anomalies = []
    for fichier in fichiers:
        try:
            s = json.loads(fichier.read_text(encoding="utf-8"))
            sequence, empreinte = s["sequence"], s["empreinte"]
            signature = base64.b64decode(s["signature"], validate=True)
            cle.verify(signature, _message(sequence, empreinte, s["cree_le"]))
        except (OSError, ValueError, KeyError, TypeError, InvalidSignature):
            anomalies.append(Anomalie("scelle_invalide", f"Scellé invalide : {fichier.name}"))
            continue
        ligne = conn.execute(
            "SELECT empreinte FROM registre.entree_journal WHERE sequence = %s", (sequence,)
        ).fetchone()
        if ligne is None:
            anomalies.append(
                Anomalie(
                    "journal_recul",
                    f"{fichier.name} atteste l'entrée {sequence}, mais le journal s'arrête à "
                    f"{tete} : base restaurée ou entrées supprimées.",
                )
            )
        elif ligne[0] != empreinte:
            anomalies.append(
                Anomalie("journal_reecrit", f"L'entrée {sequence} diffère de {fichier.name}.")
            )
    return anomalies


def sceller(conn: psycopg.Connection, dossier: Path, cle: Ed25519PrivateKey) -> Path:
    if not dossier.is_dir():
        raise ErreurRegistre(f"Support des scellés introuvable : {dossier}")
    # Signer un journal déjà altéré lui donnerait une fausse garantie.
    anomalies = journal.verifier(conn)
    if any(dossier.glob("scelle-*.json")):
        anomalies += verifier(conn, dossier, cle.public_key())
    if anomalies:
        raise ErreurIntegrite("Scellé refusé : " + " ".join(a.message for a in anomalies))
    tete = conn.execute(
        "SELECT sequence, empreinte FROM registre.entree_journal ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    if tete is None:
        raise ErreurRegistre("Le journal est vide : rien à sceller.")
    sequence, empreinte = tete
    date = datetime.now(UTC)
    cree_le = date.isoformat(timespec="microseconds")
    signature = base64.b64encode(cle.sign(_message(sequence, empreinte, cree_le))).decode()
    contenu = {
        "sequence": sequence, "empreinte": empreinte, "cree_le": cree_le, "signature": signature,
    }  # fmt: skip
    chemin = dossier / f"scelle-{sequence:012d}-{date:%Y%m%dT%H%M%S%fZ}.json"
    temporaire = chemin.with_suffix(".partiel")
    with temporaire.open("x", encoding="utf-8") as f:
        json.dump(contenu, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    temporaire.rename(chemin)
    with conn.transaction():
        conn.execute(
            "INSERT INTO registre.scelle_journal VALUES (%s,%s,%s,%s,%s,%s)",
            (uuid4(), sequence, empreinte, signature, str(chemin), date),
        )
    return chemin
