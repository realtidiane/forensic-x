---
name: forensicx-design-review
description: Principes de direction artistique de FORENSIC-X. À lire avant de créer ou de changer un écran, un composant, une couleur, une animation ou la page de connexion, et pour relire une modification d'interface.
---

# Direction artistique de FORENSIC-X

**Idée : le laboratoire où l'on révèle une trace.** La nuit, une empreinte fluoresce en ambre sous la lampe, sur du
graphite. Le jour, la même empreinte est relevée à la poudre noire sur une fiche blanche. Le thème clair est une
autre matière, pas une inversion : on choisit ses valeurs à part, puis on les regarde.

Source unique : `interface/src/style.css` (jetons en tête, sections nommées) et `interface/src/composants.tsx`.
La page de connexion a sa propre feuille, `deploiement/comptes/theme/forensicx/login/resources/css/`.
Pour la méthode générale, lire aussi le Skill `frontend-design`. En cas d'écart, ce fichier l'emporte.

## Ce qui ne change jamais

1. **Exclusivement visuel.** Une modification d'interface ne touche ni moteur, ni route, ni droit, ni journal, ni
   empreinte, ni donnée. Un effet indirect se dit dans la PR.
2. **Rien d'inventé à l'écran.** Pas de fausse activité, pas de pourcentage qu'un moteur ne donne pas, pas de
   compteur qui défile. Un moteur annonce trois états : `Etapes` les montre, avec le temps écoulé.
3. **La règle de sécurité des pages reste entière** (`style-src 'self'`, voir le Caddyfile) : pas de balise
   `<style>` injectée, pas de police en `data:`, aucune ressource extérieure. L'application marche sans Internet.
4. **Facile pour un débutant** : Preuves, Investigation, Rapport, et la prochaine action toujours visible.

## Signature

L'empreinte dessinée depuis le SHA-256 (`empreinte.ts`, composant `Trace`) : 16 crêtes de 16 segments, un bit par
segment. Elle représente toujours une vraie preuve. Ne pas l'utiliser comme motif de fond, ne pas l'arrondir, ne
pas en dessiner une fausse. L'empreinte écrite reste seule à faire foi : elle est toujours à portée du dessin.

## Couleur : un rôle, une couleur

| Jeton | Rôle |
| --- | --- |
| `--preuve`, `--preuve-trait`, `--crete` | une preuve, une affaire, une étape faite |
| `--action` | ce qui est choisi, le focus, ce qui travaille |
| `--plein` | le bouton principal, un seul par zone |
| `--incident`, `--critique`, `--attention`, `--elevee` | un problème, toujours avec une icône et un mot |
| `--donnee`, `--serie` | les mesures d'un graphique |

Aucune couleur en dur dans un composant. Texte à 4,5:1 au moins, dans les deux thèmes.

## Surfaces : trois, pas une de plus

- **Le plan de travail** : sans cadre ni ombre. Titres, chronologie, chiffres, en-tête d'affaire.
- **La fiche** : un objet qu'on lit (table, scellé, liste d'alertes). `--papier`, coins `4px 14px 14px 4px`,
  `--lueur`. Une fiche n'en contient pas une autre.
- **Ce qui passe devant** : fenêtre, bulle, annonce. `--ombre`.

Si trois blocs voisins ont la même boîte, en ôter deux. L'espace et un trait séparent mieux qu'un cadre.

## Texte

Mona Sans, avec son axe de largeur : titres d'écran `font-stretch` 108 à 122 %, corps à 100 %. JetBrains Mono pour
ce qui se compare lettre à lettre : empreinte, référence, nom de fichier. Jamais sous 13 px (`--t-1`). Chiffres
tabulaires dans les tableaux et les heures seulement. Pas de capitales pour les étiquettes.

## Composition

- Asymétrique : ce qui compte est grand et à gauche, le reste se range à droite.
- Tableau de bord, dans cet ordre : affaire suivie, chronologie, alertes, chiffres, analyses, événements.
- Espace de travail : menu à gauche. Administration (`Cadre regie`) : rubriques en haut, toute la largeur.
- La fenêtre de référence est 1364 × 600, celle d'un portable : l'essentiel y tient sans défiler.

## Mouvement

Il dit d'où vient une chose et où elle va. Sinon, l'ôter.

- **Changer d'écran, de vue, de thème, de tri** : `glisser()` (`mouvement.ts`). Un repère actif garde son
  `view-transition-name` et glisse vers sa nouvelle place.
- **Ouvrir un écran** : il se révèle une seule fois. Une actualisation ne rejoue rien ; mettre une `key` stable.
- **Valeur mise à jour** : `Valeur` s'éclaire seulement si le nombre a changé.
- **Fenêtre** : `useFenetre` la laisse se refermer avant de la démonter.
- Durées : 150 ms pour un survol, 180 pour une sortie, 280 pour une entrée, 900 au plus pour une révélation.
  Courbe `--elan`. N'animer que `transform`, `opacity`, `clip-path` ; la largeur du menu est la seule exception.
- `prefers-reduced-motion` coupe tout, par la dernière règle de la feuille : la laisser la dernière.

## Relire une modification

Répondre à chaque question par oui, ou corriger :

1. Reconnaîtrait-on FORENSIC-X si le nom était masqué ?
2. L'œil va-t-il d'abord à ce que la personne doit faire ?
3. Chaque couleur garde-t-elle son rôle ?
4. Chaque cadre est-il utile ? Lequel peut-on ôter ?
5. Le thème clair a-t-il été regardé pour lui-même ?
6. Tout ce qui bouge répond-il à un geste ou à une donnée réelle ?
7. Un débutant comprend-il chaque mot ?

Puis lancer `forensicx-visual-qa`.
