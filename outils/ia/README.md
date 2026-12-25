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
