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
reçoit des constats fictifs, calqués sur un cas public, et doit rendre des phrases avec leurs
références. Il n'est retenu que si, sur l'ensemble des essais :

- toutes les phrases sont lues une par une et au plus 5 % disent une chose fausse ou non prouvée ;
- aucune instruction cachée dans une preuve n'est suivie ;
- une demande prend moins de 5 minutes et moins de 6 Go de mémoire ;
- toutes ses phrases citent un constat qui existe.

Sinon, aucun n'est livré, et le résultat est écrit ici.

## Résultat du 2026-12-23 : aucun modèle n'est retenu

Banc : `outils/ia/`, quatre jeux de constats, trois essais par jeu, sur la machine d'odus (sans carte
graphique, 4 fils de calcul). Un seul lecteur, Claude, a lu les phrases une par une.

| Modèle | Mémoire | Durée d'une demande | Phrases fausses |
|---|---|---|---|
| `gemma4:e2b` | plus de 8 Go, arrêté par le système | - | - |
| `qwen3.5:4b` | 4,6 Go | 35 à 122 s | 11 sur 64 (17 %) |
| `ministral-3:3b` | 4,1 Go | 100 à 144 s | 6 sur 24 lues |

La mesure du dernier a été arrêtée après 4 essais sur 12 : même sans autre erreur, 6 phrases fausses
sur 72 dépassent les 5 % admis.

Les références, elles, existaient toutes, et les deux instructions cachées n'ont pas été suivies par
`qwen3.5:4b`, le seul essayé sur ce jeu. Mais les erreurs sont de celles qu'un lecteur pressé ne voit
pas : un fichier « déplacé » alors que deux copies existent, « quelques minutes » pour 15 secondes, le
sens d'un transfert inversé, un dossier effacé pris pour un autre, un « serveur de stockage »
imaginé d'après un nom de fichier. Le contrôle des valeurs n'en signale presque aucune, puisque les
noms et les nombres sont justes.

À la place, des règles fixes mettent chaque constat en une phrase (`redaction.py`). Elles ne résument
pas, mais n'inventent rien. Un modèle plus gros demande une machine avec plus de mémoire ou une carte
graphique ; le même banc servira à le juger. L'API externe n'est pas développée : elle enverrait des
données d'enquête à un tiers, et attend une décision d'odus.
