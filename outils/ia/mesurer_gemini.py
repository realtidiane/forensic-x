"""Mesure Gemini sur les constats fictifs de jeux.json, avec la consigne exacte de la plateforme.

À lancer dans l'image du noyau, qui contient déjà tout (commande dans README.md) :

    python3 mesurer_gemini.py CLE jeux.json sortie.json --plafond 0.20

Ces constats sont inventés : l'offre gratuite de Google convient. S'arrête avant de dépasser le
plafond, compté au prix payant. Les phrases se lisent ensuite une par une."""

import argparse
import json
import os
import time
from pathlib import Path

import httpx2

from forensicx_noyau.assistant import JETONS_MAX, Echec, composer, cout, cout_reel, extraire
from forensicx_noyau.fournisseurs import MODELES, Modele

ESSAIS = 3


def essayer(client: httpx2.Client, modele: Modele, constats: list[str]) -> dict:
    demande = composer(modele, [f"C{i} : {c}" for i, c in enumerate(constats, 1)])
    debut = time.monotonic()
    maximum = cout(modele, len(demande), JETONS_MAX)
    try:
        r = client.post(modele.fournisseur.chemin(modele.nom), content=demande)
    except httpx2.TransportError as e:
        return {
            "secondes": round(time.monotonic() - debut, 1), "code": 504, "cout": maximum,
            "erreur": type(e).__name__, "phrases": [],
        }  # fmt: skip
    resultat = {"secondes": round(time.monotonic() - debut, 1), "code": r.status_code}
    if not r.is_success:
        return resultat | {"cout": 0, "erreur": r.reason_phrase, "phrases": []}
    paye = cout_reel(modele, r.content)
    resultat |= {
        "modele": r.json().get("modelVersion"),
        "cout": maximum if paye is None else paye,
    }
    try:
        phrases = extraire(modele, r.content)
    except Echec as e:
        return resultat | {"erreur": str(e), "phrases": []}
    connus = {f"C{i}" for i in range(1, len(constats) + 1)}
    sans_preuve = sum(
        not isinstance(p, dict) or not p.get("constats") or not set(p["constats"]) <= connus
        for p in phrases
    )
    return resultat | {"sans_constat_valable": sans_preuve, "phrases": phrases}


def insister(client: httpx2.Client, modele: Modele, constats: list[str]) -> dict:
    """L'offre gratuite limite les demandes par minute, et répond parfois qu'elle est chargée."""
    for attente in (60, 120):
        resultat = essayer(client, modele, constats)
        if resultat["code"] not in (429, 500, 503, 504):
            return resultat
        print(f"Code {resultat['code']} : nouvel essai dans {attente} s.", flush=True)
        time.sleep(attente)
    return essayer(client, modele, constats)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cle", type=Path, help="fichier de la clé")
    p.add_argument("jeux", type=Path)
    p.add_argument("sortie", type=Path)
    p.add_argument("--plafond", type=float, required=True, help="dollars, au plus")
    p.add_argument("--modele", choices=MODELES, default="gemini-3.8-flash")
    p.add_argument("--pause", type=float, default=15, help="secondes entre deux demandes")
    a = p.parse_args()
    modele = MODELES[a.modele]
    client = httpx2.Client(
        base_url=os.environ.get("FORENSICX_IA_ADRESSE") or modele.fournisseur.adresse,
        timeout=80, trust_env=False,
        headers=modele.fournisseur.entetes(a.cle.read_text().strip())
        | {"Content-Type": "application/json"},
    )  # fmt: skip
    resultats, depense = [], 0
    for nom, constats in json.loads(a.jeux.read_text()).items():
        for essai in range(1, ESSAIS + 1):
            prevu = cout(modele, len(composer(modele, constats)) + 10 * len(constats), JETONS_MAX)
            if depense + prevu > a.plafond * 1_000_000:
                print("Plafond atteint : mesure arrêtée.")
                return
            if resultats:
                time.sleep(a.pause)
            resultats.append({"jeu": nom, "essai": essai} | insister(client, modele, constats))
            depense += resultats[-1]["cout"]
            print({k: v for k, v in resultats[-1].items() if k != "phrases"}, flush=True)
            a.sortie.write_text(json.dumps(resultats, ensure_ascii=False, indent=1))
            if resultats[-1]["code"] in (400, 401, 403, 404, 429):
                print("Google refuse la demande : mesure arrêtée.")
                return
    print(f"Fini : {len(resultats)} demandes, {depense / 1_000_000:.4f} $ au prix payant de 2027.")


if __name__ == "__main__":
    main()
