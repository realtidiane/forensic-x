# Une IA locale pour poser une question en français

Demande d'odus le 2026-12-23 : faire tourner l'assistant avec Ollama, et essayer `deepseek-r1:8b`,
`llama3.1:8b` et `qwen3:8b`. S'y ajoutent deux modèles plus récents, `granite4.2:8b` et
`bonsai-2:9b`.

Deux rôles sont mesurés, avec des critères écrits avant la mesure.

1. **Résumer des constats**, comme en phase 5 : même banc, mêmes critères (au plus 5 % de phrases
   fausses, moins de 5 minutes, aucune instruction cachée suivie). La mémoire admise passe de 6 à
   8 Go : une analyse à la fois tourne sur la plateforme, et le modèle attendrait son tour.
2. **Changer une question en recherche** : « quels fichiers ont été effacés le 12 mars ? » devient un
   type de résultats, un texte et deux dates, que l'analyste voit et corrige. Le modèle ne reçoit
   aucune preuve, donc aucune instruction cachée, et n'écrit aucune phrase. Un modèle est retenu s'il
   donne la bonne recherche pour au moins 23 questions sur 25, en moins de 60 secondes chacune.

Les questions sont dans `outils/ia/questions.json`. Six servent à régler la consigne ; les 25 autres
ne servent qu'à mesurer, sans retoucher la consigne ensuite. Elles ont été écrites par Claude, qui a
aussi écrit la consigne : de vraies questions d'analystes donneront sans doute un moins bon résultat.

## Résultats

Mesures du 23 décembre 2026 sur la machine virtuelle : processeur seul, 4 cœurs donnés au modèle.

| Rôle | `llama3.1:8b` | `qwen3:8b` | `deepseek-r1:8b` |
| --- | --- | --- | --- |
| Résumer des constats (moins de 5 min) | 12 phrases vraies, mais les 4 derniers constats oubliés ; 3 à 5 min | rien avant 5 min 50 s, deux fois | non mesuré |
| Question entière en recherche (23 sur 25) | 14 | 10 | 0 sur 6, puis arrêt : 62 à 107 s par question |

Aucun modèle n'est retenu pour ces deux rôles. La plupart des fautes du second portaient sur les dates et
sur le texte à recopier, ce que des règles font sans erreur de calcul. D'où un rôle plus étroit, écrit
ensuite : **les règles lisent les dates et le texte, le modèle choisit seulement les types de
résultats**, et parfois un nom propre.

Comme les 25 premières questions avaient servi à trouver cette idée, 25 autres ont été écrites avant
toute nouvelle mesure (`mesure_2`), avec les mêmes seuils.

| Rôle étroit | `llama3.1:8b` | `qwen3:8b` |
| --- | --- | --- |
| Réglage, 6 questions | 4 | 5 |
| Premières questions, 25 | 22 | 24 |
| **Questions neuves, 25** | **21** | **23** |
| Durée la plus longue, modèle déjà en mémoire | 10 s | 9 s |

La toute première question a pris 81 s avec `llama3.1:8b`, le temps de lire le modèle sur le disque : le
seuil de 60 s ne vaut donc qu'une fois le modèle en mémoire.

`qwen3:8b` est retenu, de justesse. `deepseek-r1:8b` ne l'est pas : il raisonne avant de répondre,
même quand on lui demande le contraire, et dépasse déjà la minute.

Ses deux fautes sur les questions neuves :

- « entre le 1er et le 3 avril 2026 » : une faute des règles, pas du modèle. Corrigée après la mesure,
  et vérifiée par un test. Le résultat reste écrit 23.
- « Toutes les traces de « facture mars.docm » » : deux types choisis au lieu de tous. L'analyste ne
  verrait pas les autres traces s'il ne relisait pas la recherche.

## Ce qui est livré

- Un écran « Recherche » dans chaque affaire : tous les résultats, datés ou non, par type, texte et
  dates. Il manquait : la chronologie ignore ce qui n'a pas de date.
- La question remplit les filtres, visibles et modifiables. Sans modèle, les règles seules suffisent
  pour les dates et le texte.
- Le modèle en option (`gerer.py activer-ia`), dans son conteneur, sans preuve ni Internet, avec son
  empreinte vérifiée.

## Limites

- 23 sur 25 est le seuil même : une question de moins et il était refusé. Sur 25 questions, la vraie
  part de réussite peut aller d'environ trois quarts à presque toutes.
- Claude a écrit les questions, la consigne et les règles. De vraies questions donneront sans doute un
  moins bon résultat.
- Les règles ne lisent pas « hier », « la semaine dernière » ni une date sans année.
- « La nuit du 5 au 6 » donne les deux jours entiers.
