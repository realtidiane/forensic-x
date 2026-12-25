# Mesure des pistes

Montre les pistes que les règles proposent, avec leurs constats, pour les lire une par une. Depuis `noyau/`,
avec un PostgreSQL d'essai (`FORENSICX_TEST_BASE`) :

```sh
uv run python ../outils/pistes/mesurer.py inventees ../outils/pistes/affaires.json
uv run python ../outils/pistes/mesurer.py export DOSSIER
```

Une base provisoire est créée puis effacée. `DOSSIER` contient un export de cas publics, jamais mis dans Git.
Critères et résultat : `docs/plans/2026-12-26-pistes-regles.md`.
