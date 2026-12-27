---
name: forensicx-visual-qa
description: Vérification visuelle de FORENSIC-X avec Playwright, écrans, thèmes, tailles, interactions et animations. À lancer après tout changement d'interface ou de page de connexion, avant d'ouvrir une PR.
---

# Vérifier l'interface de FORENSIC-X

Regarder, corriger, regarder encore : deux cycles au moins. Un contrôle automatique vert ne dit pas que c'est beau.

## 1. Une plateforme d'essai

Jamais sur une plateforme qui contient de vraies affaires, et jamais `deploiement/essai.sh` sur la machine
d'une personne : il partage le projet Docker de sa plateforme. Dans un environnement à part, avec quatre comptes
d'essai neufs (voir `deploiement/essai.sh`) :

```bash
cd interface && npm run verifier
export FORENSICX_ESSAI_SESSIONS=/tmp/sessions     # hors du dépôt : ce sont des sessions ouvertes
node essais/parcours.mjs                          # parcours complet ; garde les sessions
```

Playwright n'est pas une dépendance de l'application : l'installer à part, comme le fait `essai.sh`.

## 2. Tous les écrans

```bash
FORENSICX_ESSAI_IMAGES=/tmp/captures node essais/visuel.mjs            # tout, environ 4 minutes
FORENSICX_ESSAI_IMAGES=/tmp/captures node essais/visuel.mjs bord connexion   # seulement ceux-là
FORENSICX_ESSAI_AXE=/chemin/axe.min.js …                               # accessibilité en plus
```

Donner aussi `FORENSICX_ESSAI_MOT_DE_PASSE`, celui de `parcours.mjs` : sans lui, les pages du code ne s'ouvrent pas et
le contrôle échoue. Elles ne ressemblent pas à la première page, et un débordement s'y est déjà caché.

Il ouvre chaque écran en sombre et en clair, à 1920 × 1080, 1364 × 600 et 390 × 844. Il échoue sur un débordement,
une erreur de page, une ressource refusée par la règle de sécurité, une animation rejouée par une actualisation ou
active malgré la réduction demandée. Un nouvel écran s'ajoute à la table `ECRANS`.

**Ouvrir ensuite les captures** et juger avec les questions de `forensicx-design-review`. Noter les défauts,
corriger, reprendre les captures touchées.

## 3. Les gestes, à la main ou dans un script

| Geste | Attendu |
| --- | --- |
| Passer d'une étape, d'une vue, d'une rubrique à l'autre | le trait actif glisse, l'écran ne devient jamais blanc |
| Tirer une période sur la frise, puis la retirer | elle s'ouvre depuis sa place, et revient |
| Survoler la frise | la bulle donne la période, les nombres et les alertes réelles |
| Cliquer une alerte du tableau de bord | l'enquête s'ouvre sur cette alerte |
| Trier un tableau au clavier et à la souris | les lignes glissent, `aria-sort` change |
| Ouvrir une fenêtre, puis Échap | elle entre, s'efface, et le focus revient au bouton |
| Faire une action | une annonce paraît ; un incident reste jusqu'à ce qu'on le ferme |
| Réduire le menu, ouvrir « Vues détaillées » | tout reste utilisable au clavier |
| Changer de thème | immédiat, en fondu, gardé après rechargement |
| Se connecter : erreur, œil du mot de passe, envoi | l'erreur se lit, l'entrée ne se rejoue pas, le bouton montre l'attente |
| Lancer une vraie analyse | en attente, en cours, résultat ou échec : jamais un pourcentage |

Pour juger un mouvement, le filmer (`Page.startScreencast`) et regarder les images une à une.

## 4. Pièges connus

- Keycloak garde les fichiers du thème 30 jours. À chaque changement de style ou d'image de la connexion, augmenter
  le numéro du nom de fichier et `theme.properties`.
- Un moteur de capture lent montre un état intermédiaire : attendre 1,8 s avant de juger.
- `.console` est isolée : une lumière placée derrière ne doit jamais voiler un texte.
- Dans `parcours.mjs`, les noms qui se recoupent (« Menu », « Réduire le menu ») demandent `exact: true`.

## 5. Avant la PR

Dire ce qui a réellement été lancé, avec le résultat. Un essai non fait s'écrit « non fait ». Joindre des captures
avant et après, dans les deux thèmes. L'installation complète doit avoir réussi à part avant toute mise en service.
