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

## Résultat : cinq règles gardées, deux retirées

Règles figées en `923d1e6`, puis mesurées avec `outils/pistes/mesurer.py`. Toutes les pistes ont été lues.

| | Sept règles | Cinq règles gardées |
| --- | --- | --- |
| Pistes | 17 | 11 |
| Utiles | 12 (71 %) | 10 (91 %) |
| Banales | 4 | 1 |
| Trompeuses | 1 (6 %) | 0 |
| Journée ordinaire, au pire | 3 pistes | 1 piste |
| Affaire publique, au pire | 3 pistes, 0,3 s | 3 pistes, 0,1 s |

- **Retirées : « programme installé pour durer » et « compte devenu administrateur ».** La moitié de leurs
  pistes venait des journées ordinaires : une application installée dans le profil, un agent de supervision,
  un nouvel administrateur. Avec elles, le serveur ordinaire avait trois pistes pour une admise.
- **La piste trompeuse était un mot.** « Ce script a été créé », alors que Windows avait noté un déplacement.
  Le texte dit maintenant « est apparu à cet endroit ». Corrigé après avoir vu le cas : la seconde colonne est
  donc un peu optimiste.
- **Cas publics : quatre pistes, toutes de l'attaque.** Les trois scripts pirates du serveur d'Ali Hadi, et la
  seconde machine qui a joint le serveur du pirate dans le cas 001. Aucune piste dans les trois autres
  affaires, où il n'y a pas d'attaque connue.

Ce que cela ne prouve pas :

- L'export des cas publics ne contient aucun journal d'événements de Windows. « Journal vidé », « archive
  effacée » et « support après une archive » n'ont donc servi que sur des affaires inventées, écrites par la
  même personne que les règles.
- Une attaque sans script déposé, archive ni adresse commune ne donne aucune piste. L'écran le dit.
- Onze pistes, c'est peu : un seul avis change dix points.
- Une piste ne se rejette pas encore : elle reste affichée tant que ses constats existent.
