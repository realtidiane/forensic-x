# Moteur des journaux Windows : Hayabusa

Lance Hayabusa sans le modifier et convertit ses alertes au
[format commun](../../docs/format-analyses.md).

**Ce dossier est indépendant du reste**, comme celui de Volatility 3. La licence d'Hayabusa
(RPL 1.5) oblige à publier toute modification ou extension, même pour un usage interne : ne
modifiez ni le programme, ni ses réglages. Les règles de détection sont sous licence DRL 1.1, qui
demande de citer leurs auteurs avec chaque alerte.

## Entrée

Un journal `.evtx`, ou une archive `.zip` qui en contient. Copiez de préférence tout le dossier
`C:\Windows\System32\winevt\Logs`.

## Ce que l'analyste doit savoir

- Les alertes d'information restent dans la sortie brute : elles sont trop nombreuses.
- Au-delà de 20 000 alertes, les règles rares restent entières et les plus fréquentes sont montrées en
  partie, les plus anciennes d'abord. Un message nomme ces règles et donne leur total.
- Hayabusa ne signale pas un journal coupé. Le moteur compare donc chaque journal à la taille
  que son en-tête annonce, et marque l'analyse « incomplète ».
- Une règle déclenchée est un indice, pas une preuve de compromission.

## Essais

    uv run pytest
    tests/essai.sh        # avec Docker : compare à Hayabusa lancé seul
