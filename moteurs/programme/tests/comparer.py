"""Compare les constats du moteur à capa lancé seul, et au texte d'essai."""

import hashlib
import json
import sys
import zipfile
from pathlib import Path

resultat, direct, archive = map(Path, sys.argv[1:])
constats = [json.loads(x) for x in (resultat / "constats.jsonl").open(encoding="utf-8")]


def de(type_: str) -> list[dict]:
    return [c["donnees"] for c in constats if c["type"] == type_]


with zipfile.ZipFile(archive) as z:
    attendus = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist()}
assert {x["fichier"]: x["sha256"] for x in de("programme_examine")} == attendus
regles = json.loads(direct.read_text(encoding="utf-8"))["rules"]
seuls = {n for n, r in regles.items() if not r["meta"].get("lib")}
lues = {x["nom"] for x in de("capacite")}
assert lues and lues == seuls, lues ^ seuls
reconnues = {(x["fichier"], x["regle"]) for x in de("regle_yara")}
assert reconnues == {("texte.txt", "TELEKOM_SECURITY_Get_Windows_Proxy_Configuration")}, reconnues
print(f"{len(lues)} capacités identiques à capa lancé seul, règle YARA attendue reconnue.")
