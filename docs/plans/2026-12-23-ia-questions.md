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

`deepseek-r1:8b` est écarté : il raisonne avant de répondre, même quand on lui demande le contraire, et
dépasse déjà la minute. `qwen3:8b` atteignait le seuil, de justesse, et a été préparé pour la livraison.

**L'essai d'installation l'a remis en cause.** « Quels fichiers ont été effacés ? » cherchait les dates
de modification, pas les effacements : une réponse vide aurait pu passer pour une absence de preuve. La
consigne a été corrigée, puis mesurée une seule fois sur 25 questions écrites avant la correction.

| `qwen3:8b`, consigne corrigée | Justes |
| --- | --- |
| Questions déjà vues, 6, 25 et 25 | 5, 25 et 25 |
| **Questions neuves, 25 (`mesure_3`)** | **19**, 12 s au plus |

Le modèle est refusé : le seuil était de 23. L'écart entre 25 et 19 montre que la consigne s'était
ajustée aux questions connues, pas au besoin.

## Ce qui est livré : des règles, sans modèle

Les questions d'un enquêteur nomment presque toujours ce qu'elles cherchent : « alertes », « tâches
planifiées », « fichiers effacés ». Une liste d'expressions le lit aussi bien, tout de suite et sans
mémoire. Si aucune ne convient, la recherche porte sur tout.

Les règles ont été réglées sur les 81 questions précédentes, puis mesurées une seule fois sur 25 autres
(`mesure_4`) : **23 justes sur 25**. Les deux fautes (« récupérer » avec le navigateur, « ATT&CK » pris
pour un nom) ont été corrigées ensuite ; le résultat reste écrit 23.

- Un écran « Recherche » dans chaque affaire : tous les résultats, datés ou non, par type, texte et
  dates. Il manquait : la chronologie ignore ce qui n'a pas de date.
- La question remplit les filtres, visibles et modifiables.

## Limites

- Claude a écrit `mesure_4` avant les règles, mais la connaissait en les écrivant : 23 sur 25 est
  optimiste. De vraies questions d'analystes donneront sans doute moins.
- Une recherche mal comprise peut cacher un résultat. Une liste vide ne prouve donc rien tant que les
  filtres n'ont pas été relus.
- Les règles ne lisent pas « hier », « la semaine dernière » ni une date sans année.
- « La nuit du 5 au 6 » donne les deux jours entiers.
- Un modèle plus grand, sur une machine avec une carte graphique, n'a pas été essayé. Le banc et la
  livraison dans un conteneur sans Internet restent dans l'historique (commit 5bb7792).
