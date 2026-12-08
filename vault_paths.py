"""Resolve safe and backward-compatible Personal Vault data locations."""

from pathlib import Path


def resolve_data_directory(
    app_home: Path,
    *,
    is_frozen: bool,
    portable_marker_exists: bool,
    legacy_data_exists: bool,
    local_appdata: str | None,
) -> Path:
    """Select the vault data directory without silently moving existing data.

    Explicit portable mode and an existing v0.4 data folder take precedence.
    New frozen installations use the current Windows user's Local AppData.
    Source/development runs retain the historical beside-source location.
    """
    app_home = Path(app_home)
    beside_app = app_home / "Vault Data"

    if portable_marker_exists or legacy_data_exists:
        return beside_app

    if is_frozen and local_appdata:
        return Path(local_appdata) / "PersonalVault"

    return beside_app
