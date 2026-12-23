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
