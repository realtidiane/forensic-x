# Moteur des journaux de serveurs web

Lit le journal des accès d'un serveur web et rend, au [format commun](../../docs/format-analyses.md),
ses requêtes et ses visiteurs, avec des indices d'attaque. Il est écrit en Python, sans autre outil.

**Entrée** : un journal d'Apache ou de nginx (formats « common » et « combined »), ou d'IIS (format
W3C), seul, compressé (`.gz`), ou dans une archive `.zip` ou `.tar`. Le moteur disque range dans une
telle archive les journaux trouvés sur une image.

## Ce que l'analyste doit savoir

- Un indice dit quoi regarder d'abord. Il ne prouve ni l'attaque, ni sa réussite : une réponse 200
  veut dire que le serveur a répondu, pas que l'attaque a marché.
- Les règles sont courtes et lisibles (`src/moteur_web/indices.py`) : outil d'attaque annoncé,
  injection SQL, lecture de fichiers du serveur, commande du système, script injecté, code PHP,
  fichier sensible, script dans un dossier de dépôt, porte dérobée connue, vingt scripts absents
  demandés par la même adresse.
- Un visiteur sans indice n'est pas forcément honnête. Une ou deux demandes d'une page absente
  (`/x.php`) ne sont pas signalées : un lien mort fait la même chose.
- Ce qu'un formulaire envoie (méthode POST) n'est pas dans le journal. Une commande passée ainsi ne
  laisse que l'adresse de la page.
- Le logiciel et la page précédente sont annoncés par le visiteur : ils peuvent mentir. L'adresse est
  celle de la machine qui se connecte, parfois un relais.
- Les heures sont rendues en UTC. IIS écrit en UTC, sauf réglage contraire, que rien ne signale.
- Au plus 300 000 requêtes sont rendues. Chaque groupe (visiteur, indices, sorte de réponse) garde
  sa part, ceux avec un indice d'abord : des milliers d'essais refusés ne cachent pas celui qui a
  réussi. Toutes restent comptées, et recopiées dans `bruts/requetes.txt`.
- Un journal dont le format a été personnalisé peut n'être pas reconnu : le message le dit.
- Le journal des erreurs n'est pas lu.

## Essais

`uv run pytest`, puis `tests/essai.sh` : le conteneur, sans réseau, est comparé à un calcul séparé
sur un journal public de 10 000 requêtes.
