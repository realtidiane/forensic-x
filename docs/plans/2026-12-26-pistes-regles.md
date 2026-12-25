# Pistes à vérifier, par règles fixes

L'essai de trois IA du 2026-12-25 (branche `gemini`) a montré que les bonnes pistes se ressemblent, et que
les erreurs portent surtout sur les heures. Des règles fixes proposent donc quelques vérifications, sans IA et
sans rien envoyer dehors. Ce document est écrit avant la mesure.

## Le rôle

Un écran « Pistes », à part du rapport et des liens. Chaque piste dit quoi vérifier, pourquoi, et montre les
constats sur lesquels elle s'appuie. C'est une question, pas un constat : rien n'y accuse une personne ni ne
déclare un poste sain. L'absence de piste ne dit pas qu'il n'y a rien.

## Les sept règles

Peu, et choisies pour être sûres. Les délais viennent du bon sens, pas d'une mesure.

| Règle | Se déclenche si | Ne se déclenche pas si |
| --- | --- | --- |
| Archive effacée | Un fichier .7z, .rar ou .zip est créé dans le dossier d'une personne, puis effacé dans les 24 h (même entrée du disque) | C'est un .zip dans `AppData`, où les installations en créent sans cesse |
| Clé après une archive | Un support USB est branché dans l'heure qui suit la création d'une telle archive | |
| Compte devenu administrateur | Un compte est créé, puis ajouté à un groupe d'administrateurs dans les 24 h (même identifiant de sécurité) | C'est le premier jour du journal : l'installation de Windows fait pareil |
| Journal vidé | Windows a noté qu'un journal d'événements a été vidé | |
| Programme installé pour durer | Une tâche, un service ou un démarrage automatique lance un programme créé à moins de 10 min de lui, dans un dossier inhabituel | |
| Script déposé puis appelé | Un script du site est créé, puis demandé dans les 24 h par une requête qui ressemble à une commande, à une porte dérobée ou à un dépôt, avec réponse 200 | Seul l'outil du visiteur ou une injection SQL est suspect |
| Autres machines | Une adresse d'Internet déjà proposée comme lien a échangé avec 2 à 10 machines | |

Les heures comparées viennent toujours de la même preuve, ou d'un disque et de ses propres journaux : leur
horloge est la même. Exception, le script appelé, quand le journal web vient d'une autre machine : la raison le
dit.

## La mesure et ses critères

Les règles sont figées avant de regarder ce qu'elles donnent. Puis :

1. **Six affaires inventées neuves**, écrites après les règles, dont deux journées ordinaires avec mises à
   jour, installations, archives et compte ajouté normalement.
2. **Les cas publics** déjà analysés dans la plateforme : cas 001 de DFIR Madness, « Web Server Case »
   d'Ali Hadi, et les autres affaires ESSAI-CLAUDE.

Chaque piste est lue et classée comme pour l'IA : utile, banale ou trompeuse.

| Critère | Seuil |
| --- | --- |
| Pistes utiles | au moins 60 % |
| Pistes trompeuses | au plus 10 % |
| Journée ordinaire | au plus une piste |
| Affaire publique | au plus 20 pistes, et moins de 3 s |

Une règle qui manque ses critères est retirée, pas réglée sur le cas qui la met en défaut. Si elle est
corrigée quand même, ce document le dit et le cas ne compte plus comme neuf.
