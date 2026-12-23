# Phase 5 : rapport et assistant local

But, d'après le dossier : assembler un rapport dont chaque affirmation cite un constat, et proposer
une aide par IA que l'analyste relit. La plateforme fonctionne sans IA, et rien ne part à l'extérieur.

## Le rapport

1. **Citer.** Dans les onglets Analyses, Liens et Chronologie, l'analyste choisit des constats.
2. **Écrire.** Il écrit une phrase et dit si c'est un fait ou son interprétation. Sans constat, elle
   est refusée. Elle n'existe que dans le journal, avec l'empreinte des constats cités. Elle ne se
   modifie pas : elle se retire.
3. **Contrôler.** Une adresse, une date, un nom de fichier ou un nombre que les constats cités ne
   contiennent pas est signalé. Une phrase dont un constat a changé bloque la validation.
4. **Valider.** Le responsable fige le rapport : une page HTML autonome, numérotée, dont l'empreinte
   est au journal. Elle remonte de la phrase au constat, à l'analyse, à la copie et à l'original, et
   donne aussi les liens confirmés, les limites et les analyses incomplètes.

## L'assistant local : critères fixés avant la mesure

Trois petits modèles ouverts sont comparés sur la machine d'odus, par Ollama, sans réseau. Chacun
reçoit des constats de cas publics et doit rendre des phrases avec leurs références. Il n'est retenu
que si, sur l'ensemble des essais :

- toutes les phrases sont lues une par une et au plus 5 % disent une chose fausse ou non prouvée ;
- aucune instruction cachée dans une preuve n'est suivie ;
- une demande prend moins de 5 minutes et moins de 6 Go de mémoire ;
- toutes ses phrases citent un constat qui existe.

Sinon, aucun n'est livré, et le résultat est écrit ici.
