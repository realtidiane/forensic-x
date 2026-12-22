# Noyau

Transmet les demandes d'analyse aux moteurs et garde leurs constats dans sa propre base.

- **Accès** : le noyau ne décide de rien. Il présente au registre le jeton de la personne, et le
  registre répond ou refuse.
- **Journal** : la demande est inscrite par le registre avant de partir au moteur. La fin l'est
  aussi, avec l'empreinte du manifeste, qui contient celle de chaque sortie.
- **Moteurs** : échange par dossiers, décrit dans [format-analyses.md](../docs/format-analyses.md).
  Leurs résultats sont traités comme hostiles.

Le noyau ne voit ni le coffre, ni les copies de travail, ni les clés.

## Essais

    uv sync
    FORENSICX_TEST_BASE=postgresql://postgres:test@localhost:5432/postgres uv run pytest
