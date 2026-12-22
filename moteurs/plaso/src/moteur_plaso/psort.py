"""Lance psort en évitant deux défauts de Plaso 20261027.

Un événement Windows qui contient « %%-1 » arrête psort et coupe la chronologie à cet endroit.
Un tel numéro n'existe dans aucune table de messages : le texte d'origine est gardé.

Plaso ne retient pas qu'un message est introuvable, et relit toute sa base à chaque événement : la
chronologie d'un gros serveur prendrait des heures. Les réponses vides sont retenues aussi.
"""

import sys
from collections.abc import Callable
from functools import lru_cache

from plaso.output.winevt_rc import WinevtResourcesHelper
from plaso.scripts import psort

MESSAGES_RETENUS = 64 * 1024
_chercher = WinevtResourcesHelper.GetParameterString


def _chercher_sans_arret(self, fournisseur, source, numero):
    return None if numero < 0 else _chercher(self, fournisseur, source, numero)


def _retenir(chercher: Callable) -> Callable:
    retenue = lru_cache(MESSAGES_RETENUS)(chercher)

    # Une fonction, et non l'objet de lru_cache, pour rester une méthode.
    def methode(self, *arguments):
        return retenue(self, *arguments)

    return methode


def principal() -> int:
    WinevtResourcesHelper.GetParameterString = _retenir(_chercher_sans_arret)
    WinevtResourcesHelper.GetMessageString = _retenir(WinevtResourcesHelper.GetMessageString)
    return psort.Main()


if __name__ == "__main__":
    sys.exit(principal())
