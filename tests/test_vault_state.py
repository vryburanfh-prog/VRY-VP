import pytest

from vault_state import vault_setup_state


@pytest.mark.parametrize(
    ("config_exists", "vault_exists", "expected"),
    [
        (False, False, "new"),
        (True, True, "existing"),
        (True, False, "incomplete"),
        (False, True, "incomplete"),
    ],
)
def test_vault_setup_state(config_exists, vault_exists, expected):
    assert vault_setup_state(config_exists, vault_exists) == expected


@pytest.mark.parametrize(
    ("config_exists", "vault_exists"),
    [
        (True, False),
        (False, True),
    ],
)
def test_partial_vault_is_never_treated_as_new(config_exists, vault_exists):
    assert vault_setup_state(config_exists, vault_exists) != "new"
