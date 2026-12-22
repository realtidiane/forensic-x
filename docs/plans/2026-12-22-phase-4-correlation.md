# Phase 4 : corrélation entre preuves

But, d'après le dossier : rapprocher les constats de preuves différentes, expliquer chaque
rapprochement, et laisser l'analyste le confirmer ou le rejeter.

## Fonctionnement

1. **Éléments.** Après une analyse, le noyau relève dans ses constats ce qui peut se retrouver
   ailleurs : adresse IP, domaine, programme, empreinte de fichier, compte, machine.
2. **Liens.** Un élément présent dans deux preuves au moins devient un lien proposé s'il a aussi un
   point d'appui : une alerte grave, un téléchargement, une connexion vers Internet, etc. Les autres
   restent consultables comme « éléments communs ». Deux outils sur la même preuve ne se confirment
   pas : ils lisent les mêmes octets.
3. **Explication.** Un lien montre sa règle, ses points d'appui, les éléments contraires et les
   constats de chaque preuve. Il n'a pas de note : les liens sont rangés par nombre de points d'appui.
4. **Avis.** L'analyste confirme ou rejette, avec un motif. L'avis n'existe que dans le journal.
   Il garde l'empreinte du lien : si de nouvelles analyses le changent, l'écran le dit.
5. **Chronologie de l'incident.** La chronologie peut se limiter aux constats des liens confirmés.

## Critères de réussite

- Sur le cas public 001 de DFIR Madness, les liens de l'attaque sont retrouvés : l'adresse d'où elle
  vient, le programme pirate, son serveur, son empreinte.
- Chaque lien est expliqué.
- Les faux liens sont comptés, et le nombre est écrit dans la documentation.
- Un lien confirmé, puis rejeté, laisse deux entrées au journal.

## Hors de ce lot

Rapprocher deux affaires, noter les liens, interroger un service extérieur sur une adresse.
