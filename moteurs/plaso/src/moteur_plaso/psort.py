"""Lance psort en évitant un défaut de Plaso 20261027.

Un événement Windows qui contient « %%-1 » arrête psort et coupe la chronologie à cet endroit.
Un tel numéro n'existe dans aucune table de messages : le texte d'origine est gardé.
"""

import sys

from plaso.output.winevt_rc import WinevtResourcesHelper
from plaso.scripts import psort

_chercher = WinevtResourcesHelper.GetParameterString


def _chercher_sans_arret(self, fournisseur, source, numero):
    return None if numero < 0 else _chercher(self, fournisseur, source, numero)


def principal() -> int:
    WinevtResourcesHelper.GetParameterString = _chercher_sans_arret
    return psort.Main()


if __name__ == "__main__":
    sys.exit(principal())
