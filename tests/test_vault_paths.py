from pathlib import Path

import pytest

from vault_paths import resolve_data_directory


@pytest.mark.parametrize(
    ("is_frozen", "portable", "legacy", "local_appdata", "expected"),
    [
        (True, True, False, r"C:\Users\Tester\AppData\Local", Path("app") / "Vault Data"),
        (True, False, True, r"C:\Users\Tester\AppData\Local", Path("app") / "Vault Data"),
        (True, False, False, r"C:\Users\Tester\AppData\Local", Path(r"C:\Users\Tester\AppData\Local") / "PersonalVault"),
        (False, False, False, r"C:\Users\Tester\AppData\Local", Path("app") / "Vault Data"),
        (True, False, False, None, Path("app") / "Vault Data"),
    ],
)
def test_data_directory_resolution(
    is_frozen, portable, legacy, local_appdata, expected
):
    assert resolve_data_directory(
        Path("app"),
        is_frozen=is_frozen,
        portable_marker_exists=portable,
        legacy_data_exists=legacy,
        local_appdata=local_appdata,
    ) == expected


def test_portable_marker_can_be_external_or_bundled(tmp_path):
    from vault_paths import has_portable_marker

    app_home = tmp_path / "app"
    bundle_home = tmp_path / "bundle"
    app_home.mkdir()
    bundle_home.mkdir()
    assert not has_portable_marker(app_home, bundle_home)

    (bundle_home / "portable.flag").touch()
    assert has_portable_marker(app_home, bundle_home)

    (bundle_home / "portable.flag").unlink()
    (app_home / "portable.flag").touch()
    assert has_portable_marker(app_home, bundle_home)
