# Moteur réseau : Zeek

Lance Zeek 9.0.2 sur une capture réseau et rend ses journaux au
[format commun](../../docs/format-analyses.md) : connexions, noms demandés, échanges web, sessions
chiffrées, certificats, fichiers transportés et autres protocoles.

**Entrée** : une capture `.pcap` ou `.pcapng`.

## Ce que l'analyste doit savoir

- Zeek décrit ce qui a circulé. Il ne dit pas si c'est malveillant.
- Un échange chiffré garde son contenu secret : seuls le serveur, le certificat et les volumes se
  lisent.
- Les fichiers sont décrits (genre, taille, empreintes), jamais extraits. L'empreinte d'un fichier
  dont des octets manquent n'est pas celle du fichier d'origine.
- Une capture coupée est lue jusqu'au dernier paquet entier, et l'analyse est « incomplète ». Zeek
  seul perdrait les connexions encore ouvertes, ou ne signalerait rien pour un `.pcapng`.
- Les mots de passe envoyés en clair ne sont pas relevés dans les constats web. Ils restent dans la
  capture.

## Essais

    uv run pytest
    tests/essai.sh        # avec Docker : compare à Zeek lancé seul
