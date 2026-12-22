class ErreurRegistre(Exception):
    """Erreur attendue, dont le message est destiné à l'utilisateur."""


class ErreurIntegrite(ErreurRegistre):
    """Un contenu ne correspond pas à ce qui a été enregistré."""
