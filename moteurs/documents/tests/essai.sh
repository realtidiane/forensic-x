#!/usr/bin/env bash
# Lance le conteneur, sans réseau, sur une archive fabriquée ici, et relit ses résultats.
# Il faut : docker, python3.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d)
NOM=forensicx-essai-documents-$$
trap 'docker rm -f $NOM >/dev/null 2>&1 || true; rm -rf "$T"' EXIT
mkdir -p "$T"/{copies,demandes,resultats}
python3 -I - "$T/copies/preuve.zip" <<'PY'
import io, sys, zipfile
from email.message import EmailMessage
m = EmailMessage()
m["From"], m["To"], m["Subject"] = "awa@exemple.test", "moussa@exemple.test", "Essai"
m["Date"] = "Wed, 11 Mar 2026 10:30:00 +0000"
m.set_content("Bonjour")
m.add_attachment(b"%PDF-1.4\n%%EOF\n", maintype="image", subtype="jpeg", filename="photo.jpg")
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("lettre.eml", m.as_bytes())
    z.writestr("abime.pst", b"!BDN" + bytes(5000))
PY
docker build -q -t forensicx-moteur-documents .
docker run -d --name $NOM --user "$(id -u):$(id -g)" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 4g --cpus 2 --pids-limit 64 --tmpfs /tmp:size=64m \
  -v "$T/copies:/copies:ro" -v "$T/demandes:/demandes:ro" -v "$T/resultats:/resultats" \
  forensicx-moteur-documents >/dev/null
id=$(cat /proc/sys/kernel/random/uuid)
empreinte=$(sha256sum "$T/copies/preuve.zip" | cut -d' ' -f1)
printf '{"version": 1, "fichier": "preuve.zip", "sha256": "%s"}' "$empreinte" >"$T/demandes/$id.partiel"
mv "$T/demandes/$id.partiel" "$T/demandes/$id.json"
etat=$T/resultats/$id/etat.json
for _ in $(seq 60); do
  [ ! -f "$etat" ] || grep -q '"etat": "en_cours"' "$etat" || break
  sleep 1
done
cat "$etat"
# Le fichier abîmé rend l'analyse incomplète, sans arrêter le reste.
grep -q '"etat": "partielle"' "$etat" || { docker logs $NOM >&2; exit 1; }
python3 -I - "$T/resultats/$id/constats.jsonl" <<'PY'
import json, sys
lus = {c["type"]: c["donnees"] for c in map(json.loads, open(sys.argv[1]))}
assert lus["courriel"]["sujet"] == "Essai" and lus["courriel"]["pieces"] == "photo.jpg", lus
assert lus["document"]["contenu"] == "PDF" and lus["document"]["extension_trompeuse"], lus
PY
[ "$(docker exec $NOM ls /sys/class/net)" = lo ]
docker run --rm --entrypoint sh forensicx-moteur-documents -c '/usr/bin/bsdtar --version'
echo "== Essai réussi"
