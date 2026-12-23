# Service d'administration

Gère les comptes par l'API de Keycloak et rassemble l'état du système. Il n'atteint ni le coffre, ni
une base, ni une affaire.

Chaque action est d'abord inscrite au journal du registre, avec son motif, puis faite. Si Keycloak la
refuse ensuite, une seconde entrée le dit. Un compte ne se supprime pas : son nom est dans le journal.

| Route | Effet |
| --- | --- |
| `GET /api/administration/etat` | Services, moteurs, file, disques, activité, connexions |
| `GET /api/administration/comptes` | Tous les comptes, avec rôles et dernière connexion |
| `POST /api/administration/comptes` | Crée un compte et rend un mot de passe provisoire |
| `GET /api/administration/comptes/{sujet}` | Sessions, second facteur, dernières connexions |
| `PATCH /api/administration/comptes/{sujet}` | Change le nom, le courriel ou les rôles |
| `POST …/{sujet}/desactivation`, `reactivation` | Ferme ou rouvre l'accès |
| `POST …/{sujet}/reinitialisation` | Nouveau mot de passe provisoire et nouveau code |
| `POST …/{sujet}/deverrouillage` | Lève le blocage après des mots de passe faux |
| `POST …/{sujet}/fermeture-sessions` | Déconnecte la personne partout |
| `GET /api/administration/sessions` | Sessions ouvertes |

Le journal des comptes se lit au registre : `GET /api/journal-des-comptes`.

    uv sync && uv run pytest
