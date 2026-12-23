# Espace administrateur

**But**, demandé par le responsable : un compte qui gère vraiment tous les utilisateurs, avec un tableau
de bord. Contrainte retenue : ne pas affaiblir la chaîne de conservation.

## Ce que fait l'administrateur

- Comptes : créer, corriger le nom et le courriel, changer les rôles, désactiver, réactiver,
  réinitialiser le mot de passe et le code, débloquer, fermer les sessions.
- Tableau de bord : services, moteurs et file d'attente, disques, mémoire du serveur, activité du
  registre sur 14 jours, sessions, échecs de connexion. Des nombres, jamais un nom d'affaire.
- Journal des comptes, partagé avec les auditeurs.

## Voies étudiées

| Voie | Pour | Contre |
| --- | --- | --- |
| **Service à part (retenue)** | Le registre n'a pas plus de pouvoir qu'avant ; Keycloak reste caché | Un conteneur de plus, limité à 256 Mo |
| Routes dans le registre | Rien à déployer | Une faille dans la gestion des comptes toucherait le service qui détient la clé du coffre |
| Ouvrir la console de Keycloak | Aucun développement | Ses actions échappent à notre journal, et elle permet de tout changer |

## Limites

- Un administrateur malhonnête peut entrer à la place de quelqu'un en réinitialisant son compte. Cela
  se voit, au journal et chez la personne, mais n'est pas impossible. Une double validation le serait.
- Après une désactivation, un jeton déjà remis reste accepté par le registre cinq minutes au plus. Un
  administrateur déchu, lui, perd aussitôt l'espace d'administration.
- La dernière connexion est cherchée dans les 1 000 plus récentes.
- `gerer.py`, sur le serveur, ne passe pas par le journal des comptes.
