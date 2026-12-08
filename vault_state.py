"""Pure startup-state decisions for Personal Vault.

This module deliberately has no UI or storage side effects so the safety
decision can be tested without starting the desktop application.
"""


def vault_setup_state(config_exists: bool, vault_exists: bool) -> str:
    """Return 'new', 'existing', or 'incomplete' for the two required files.

    A partially present vault is never treated as a first-time installation.
    """
    if not config_exists and not vault_exists:
        return "new"
    if config_exists and vault_exists:
        return "existing"
    return "incomplete"
