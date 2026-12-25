#!/bin/bash
# Installe tout sur une machine neuve, crée quatre comptes fictifs et joue le parcours complet
# dans un navigateur. Playwright doit être disponible, ou PLAYWRIGHT_IMAGE nommer son image.
# IMAGE_PUBLIQUE : dossier rempli par moteurs/volatility/tests/image_publique.sh et
# moteurs/hayabusa/tests/journaux_publics.sh, moteurs/zeek/tests/captures_publiques.sh et
# moteurs/sleuthkit/tests/{images_publiques,disque_windows}.sh, pour analyser une vraie capture mémoire et de vrais
# journaux. Sinon, une fausse capture doit être refusée avec une explication.
set -euo pipefail
cd "$(dirname "$0")"
[ ! -e .env ] || { echo "Déjà installé ici : l'essai ne touche pas à une installation existante." >&2; exit 1; }
docker=docker; [ -w /var/run/docker.sock ] || docker="sudo docker"

if [ -n "$($docker volume ls -q --filter label=com.docker.compose.project=forensicx)" ]; then
    echo "Des volumes forensicx existent déjà : l'essai les effacerait. Arrêt." >&2; exit 1
fi

donnees=${1:-donnees}
./gerer.py preparer --donnees "$donnees"
if [ -n "${IMAGE_PUBLIQUE:-}" ]; then
    cp -r "$IMAGE_PUBLIQUE/symboles/." "$donnees/symboles/"
    export FORENSICX_ESSAI_FICHIER="$IMAGE_PUBLIQUE/memoire.dmp" FORENSICX_ESSAI_MEMOIRE=oui \
        FORENSICX_ESSAI_JOURNAUX="$IMAGE_PUBLIQUE/journaux.zip" \
        FORENSICX_ESSAI_RESEAU="$IMAGE_PUBLIQUE/cooper-grill-dvwa.pcapng" \
        FORENSICX_ESSAI_DISQUE="$IMAGE_PUBLIQUE/7-ntfs-undel.dd" \
        FORENSICX_ESSAI_POSTE="$IMAGE_PUBLIQUE/poste-windows.dd"
fi
# L'assistant Gemini, avec une fausse API : aucun essai n'appelle Google ni ne dépense.
printf 'cle-factice-des-essais' >prive/gemini.cle && chmod 600 prive/gemini.cle
./gerer.py activer-ia --plafond 2
printf 'COMPOSE_FILE=compose.yaml:essai-ia.yaml\nFORENSICX_IA_ADRESSE=http://fausse-api:9000\n' >>.env
$docker compose up -d --build --wait --quiet-pull

provisoires="{"
creer() { provisoires+="\"$1\":\"$(./gerer.py creer-compte "$@" | sed 's/.* //')\","; }
creer awa Awa Ndiaye awa@exemple.test responsable
creer moussa Moussa Fall moussa@exemple.test gardien
creer fatou Fatou Sarr fatou@exemple.test analyste
creer chef Chef Diop chef@exemple.test administrateur
./gerer.py lister-comptes
export FORENSICX_ESSAI_PROVISOIRES="${provisoires%,}}"
export FORENSICX_ESSAI_MOT_DE_PASSE="essai-$(head -c 9 /dev/urandom | base64 | tr +/ -_)"
export FORENSICX_URL=https://localhost:8443

# HORS_LIGNE=oui : les conteneurs n'ont plus aucun chemin vers Internet pendant le parcours.
sortie=$(ip route show default | awk '{print $5; exit}')
if [ "${HORS_LIGNE:-}" = oui ]; then
    sudo iptables -I DOCKER-USER -o "$sortie" -j DROP
    trap 'sudo iptables -D DOCKER-USER -o "$sortie" -j DROP 2>/dev/null || true' EXIT
fi
mesures=$(mktemp)
(while sleep 2; do $docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' && echo fin; done >"$mesures" 2>/dev/null) &
mesureur=$!

if [ -n "${PLAYWRIGHT_IMAGE:-}" ]; then
    version=${PLAYWRIGHT_IMAGE##*:v}; version=${version%%-*}
    $docker run --rm --network host --ipc host -v "$PWD/../interface/essais:/essais:ro" \
        -e FORENSICX_ESSAI_PROVISOIRES="$FORENSICX_ESSAI_PROVISOIRES" \
        -e FORENSICX_ESSAI_MOT_DE_PASSE="$FORENSICX_ESSAI_MOT_DE_PASSE" -e FORENSICX_URL="$FORENSICX_URL" \
        "$PLAYWRIGHT_IMAGE" bash -c "mkdir /tmp/e && cd /tmp/e && cp /essais/* . && npm i --silent playwright@$version && node parcours.mjs"
else
    node ../interface/essais/parcours.mjs
fi

kill "$mesureur"
python3 -I - "$mesures" <<'FIN'
import re, sys
unites = {"B": 1, "KiB": 2**10, "MiB": 2**20, "GiB": 2**30}
maximums, instant, total = {}, {}, 0
for ligne in open(sys.argv[1]):
    if ligne.strip() == "fin":
        total, instant = max(total, sum(instant.values())), {}
    elif m := re.match(r"(forensicx-\S+) ([\d.]+)([KMG]?i?B) /", ligne):
        instant[m[1]] = float(m[2]) * unites[m[3]]
        maximums[m[1]] = max(maximums.get(m[1], 0), instant[m[1]])
print("Mémoire au plus haut, relevée toutes les deux secondes environ :")
for nom, valeur in sorted(maximums.items(), key=lambda x: -x[1]):
    print(f"  {valeur / 2**20:6.0f} Mio  {nom}")
print(f"  {total / 2**20:6.0f} Mio  ensemble au même instant")
FIN
if [ "${HORS_LIGNE:-}" = oui ]; then
    sudo iptables -D DOCKER-USER -o "$sortie" -j DROP
    trap - EXIT
    echo "Parcours réussi sans Internet."
fi

# Ce qui ne doit pas être joignable depuis la passerelle.
for chemin in /admin/ /realms/master/ /realms/forensicx/account/ /metrics /health/ready \
    /interne/analyses/0b8f7d1e-3b57-4c0e-9d5a-0f6f5a3f2c11/{fin,extrait} \
    /interne/administration/{journal,etat}; do
    code=$(curl -sk -o /dev/null -w '%{http_code}' "https://localhost:8443$chemin")
    [ "$code" = 404 ] || { echo "$chemin répond $code au lieu de 404" >&2; exit 1; }
done
[ "$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:8443/api/affaires)" = 401 ]
[ "$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:8443/api/administration/comptes)" = 401 ]
if $docker compose exec -T registre python3 -c \
    "import socket; socket.create_connection(('1.1.1.1', 443), 4)" 2>/dev/null; then
    echo "Le registre peut joindre Internet." >&2; exit 1
fi
# La fausse API parle sans TLS : elle ne montrerait pas qu'il manque de quoi vérifier Google.
$docker compose exec -T passeur python3 -c \
    "import os, ssl; assert os.listdir(ssl.get_default_verify_paths().capath)" ||
    { echo "Le passeur n'a aucun certificat racine." >&2; exit 1; }
# Le passeur sort, mais n'atteint ni le registre, ni une base ; il est le seul à voir la clé.
for cible in registre:8000 comptes:8080 base-noyau:5432 base-registre:5432; do
    if $docker compose exec -T passeur python3 -c \
        "import socket; socket.create_connection(('${cible%:*}', ${cible#*:}), 4)" 2>/dev/null; then
        echo "Le passeur atteint $cible." >&2; exit 1
    fi
done
if $docker compose exec -T noyau python3 -c \
    "import socket; socket.create_connection(('fausse-api', 9000), 4)" 2>/dev/null; then
    echo "Le noyau atteint l'extérieur sans passer par le passeur." >&2; exit 1
fi
for service in $($docker compose ps --services | grep -v '^passeur$'); do
    if $docker compose exec -T "$service" sh -c 'test -e /run/secrets/gemini' 2>/dev/null; then
        echo "$service voit la clé de Gemini." >&2; exit 1
    fi
done
if $docker compose logs 2>&1 | grep -qF cle-factice-des-essais; then
    echo "La clé de Gemini est dans un journal technique." >&2; exit 1
fi
./gerer.py desactiver-ia
[ ! -e prive/gemini.cle ] && [ -z "$($docker compose --profile ia ps -q passeur)" ] ||
    { echo "Le passeur ou la clé restent après l'arrêt de l'assistant." >&2; exit 1; }
for moteur in volatility hayabusa plaso zeek suricata sleuthkit web programme extraction; do
    if [ "$($docker compose exec -T moteur-$moteur ls /sys/class/net)" != lo ]; then
        echo "Le moteur $moteur a un accès réseau." >&2; exit 1
    fi
done
echo "Installation vérifiée."

# Sauvegarde, puis perte de la machine : seuls prive/ et le support de sauvegarde restent.
support=$(mktemp -d)
registre() {
    $docker compose exec -T registre sh -c \
        'PGPASSWORD="$(cat /run/secrets/base_registre_service)" exec forensicx-registre "$@"' -- "$@"
}
machine_neuve() {
    $docker compose down -v 2>/dev/null
    rm -rf "$donnees" .env
    ./gerer.py preparer --donnees "$donnees" >/dev/null
}
./sauvegarde.py creer "$support"
ancien=$(ls "$support/etats")
registre ouvrir-affaire --reference APRES --intitule "Après la première sauvegarde" --responsable awa --acteur essai
registre sceller
sleep 1
./sauvegarde.py creer --complet "$support"

machine_neuve
if ./sauvegarde.py restaurer --etat "$ancien" "$support" | tee /tmp/retour; then
    echo "Un retour en arrière n'a pas été signalé." >&2; exit 1
fi
grep -q journal_recul /tmp/retour

machine_neuve
./sauvegarde.py restaurer "$support"
./gerer.py lister-comptes | grep -q '^fatou : Fatou Sarr, analyste$'
./gerer.py lister-comptes | grep -q '^ibra (désactivé) : Ibrahima Diallo, auditeur$'
# L'analyse arrêtée pendant le parcours n'a pas de manifeste.
diff <($docker compose exec -T base-noyau psql -U noyau -Atc 'SELECT sha256_manifeste FROM noyau.analyse WHERE sha256_manifeste IS NOT NULL' | sort) \
    <(sha256sum "$donnees"/analyses/*/resultats/*/manifeste.json | cut -d' ' -f1 | sort)
# Changement de serveur : tout doit être identique, et une seule ligne en moins doit se voir.
migration=$(mktemp -d)
./sauvegarde.py creer --migration "$migration"
[ -z "$($docker compose ps -q registre noyau passerelle)" ] ||
    { echo "L'ancien serveur répond encore après la migration." >&2; exit 1; }
machine_neuve
./sauvegarde.py restaurer "$migration" | tee /tmp/migration
grep -q "Rien n'a été perdu" /tmp/migration
./gerer.py lister-comptes | grep -q '^fatou : Fatou Sarr, analyste$'
./gerer.py lister-comptes | grep -q '^ibra (désactivé) : Ibrahima Diallo, auditeur$'
machine_neuve
python3 -I - "$migration" <<'FIN'
import json, pathlib, sys
(chemin,) = pathlib.Path(sys.argv[1]).glob("etats/*/manifeste.json")
m = json.loads(chemin.read_text())
nombre, somme = m["inventaire"]["tables"]["noyau noyau.constat"].split()
m["inventaire"]["tables"]["noyau noyau.constat"] = f"{int(nombre) + 1} {somme}"
chemin.write_text(json.dumps(m))
FIN
if ./sauvegarde.py restaurer "$migration" 2>/tmp/ecarts; then
    echo "Une ligne perdue n'a pas été signalée." >&2; exit 1
fi
grep -q "Migration incomplète, écarts : 1\\." /tmp/ecarts
$docker compose up -d --wait
rm -rf "$migration"
echo "Changement de serveur vérifié."
if ./sauvegarde.py restaurer "$support" 2>/dev/null; then
    echo "Une restauration a remplacé un registre existant." >&2; exit 1
fi
rm -rf "$support"
echo "Sauvegarde et restauration vérifiées."
