# Mesures d'IA

`mesurer.py` et `mesurer_questions.py` ont servi pour les modèles locaux, sur un Ollama.
`mesurer_gemini.py` mesure Gemini, avec la consigne exacte de la plateforme. Il n'envoie que les
constats inventés de `jeux.json` : ni preuve, ni affaire.

Depuis `deploiement/`, sur la machine où se trouve la clé, sans toucher à la plateforme :

```sh
mkdir -p ~/mesure-gemini
docker build -q -t mesure-gemini ../noyau
docker run --rm --read-only --cap-drop ALL --user "$(id -u):$(id -g)" \
  -v "$PWD/../outils/ia:/ia:ro" -v "$PWD/prive/gemini.cle:/cle:ro" -v ~/mesure-gemini:/sortie \
  mesure-gemini python3 /ia/mesurer_gemini.py /cle /ia/jeux.json /sortie/gemini.json --plafond 0.20
docker image rm mesure-gemini
```

Douze demandes, quatre minutes environ, plus si Google fait attendre. Le programme
s'arrête de lui-même avant le plafond. Il n'affiche jamais la clé. Critères : `docs/plans/2026-12-25-gemini.md`.

## Pistes à vérifier

`mesurer_pistes.py` mesure une IA qui propose des vérifications, sur les affaires inventées de `pistes.json`.
Critères : `docs/plans/2026-12-25-pistes.md`. Pour un modèle servi par FreeLLMAPI, avec sa clé dans un fichier,
depuis `deploiement/` :

```sh
mkdir -p ~/mesure-pistes
docker build -q -t mesure-pistes ../noyau
mesurer() {  # MODELE SORTIE
  docker run --rm --read-only --cap-drop ALL --user "$(id -u):$(id -g)" \
    -v "$PWD/../outils/ia:/ia:ro" -v "$CLE:/cle:ro" -v ~/mesure-pistes:/sortie \
    mesure-pistes python3 /ia/mesurer_pistes.py mesurer /cle /ia/pistes.json "/sortie/$2" \
    --modele "$1" --adresse http://host.docker.internal:31415
}
CLE=/chemin/du/fichier/de/la/cle
mesurer openai/gpt-oss-120b gpt-oss-120b.json
```

Douze demandes, treize minutes environ par modèle : une pause d'une minute respecte les offres gratuites.
Sans `--adresse`, le modèle est un Gemini et la clé celle de Google. La clé n'est jamais affichée.
