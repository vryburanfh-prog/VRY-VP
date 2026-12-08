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


def test_payload_validator_accepts_valid_payload():
    from vault_state import validate_vault_payload

    payload = {"totp_secret": "A" * 32, "entries": [{"title": "Example"}]}
    assert validate_vault_payload(payload) is payload


def test_payload_validator_rejects_invalid_totp_secret():
    from vault_state import validate_vault_payload

    with pytest.raises(ValueError):
        validate_vault_payload({"totp_secret": "bad!", "entries": []})


def test_payload_validator_rejects_non_object_entry():
    from vault_state import validate_vault_payload

    with pytest.raises(ValueError):
        validate_vault_payload({"totp_secret": "A" * 32, "entries": ["invalid"]})


def test_payload_validator_rejects_non_string_entry_fields():
    from vault_state import validate_vault_payload

    with pytest.raises(ValueError):
        validate_vault_payload({"totp_secret": "A" * 32, "entries": [{"title": 42}]})


def test_payload_validator_rejects_excessive_account_count():
    from vault_state import MAX_ENTRIES, validate_vault_payload

    payload = {"totp_secret": "A" * 32, "entries": [{}] * (MAX_ENTRIES + 1)}
    with pytest.raises(ValueError, match="supported limit"):
        validate_vault_payload(payload)


def test_payload_validator_rejects_oversized_account_field():
    from vault_state import validate_vault_payload

    payload = {
        "totp_secret": "A" * 32,
        "entries": [{"notes": "x" * 10_001}],
    }
    with pytest.raises(ValueError, match="notes length limit"):
        validate_vault_payload(payload)


def test_payload_validator_rejects_missing_account_list():
    from vault_state import validate_vault_payload

    with pytest.raises(ValueError, match="account list"):
        validate_vault_payload({"totp_secret": "A" * 32})


@pytest.mark.parametrize(
    ("current", "expected", "should_clear"),
    [
        ("copied secret", "copied secret", True),
        ("new unrelated text", "copied secret", False),
        ("", "copied secret", False),
        ("same", None, False),
    ],
)
def test_clipboard_is_cleared_only_when_value_is_unchanged(current, expected, should_clear):
    from vault_state import clipboard_matches_expected

    assert clipboard_matches_expected(current, expected) is should_clear


@pytest.mark.parametrize(
    "state",
    [
        None,
        [],
        {"failures": True, "locked_until": 0},
        {"failures": -1, "locked_until": 0},
        {"failures": 1.5, "locked_until": 0},
        {"failures": 1, "locked_until": float("nan")},
        {"failures": 1, "locked_until": -1},
        {"failures": 1, "locked_until": "tomorrow"},
    ],
)
def test_attempt_state_rejects_malformed_values(state):
    from vault_state import validate_attempt_state

    with pytest.raises(ValueError):
        validate_attempt_state(state, 1_000_000)


def test_attempt_state_clamps_excessive_future_lockout():
    from vault_state import validate_attempt_state

    result = validate_attempt_state(
        {"failures": 3, "locked_until": 9_999_999_999},
        1_000_000,
    )
    assert result == {"failures": 3, "locked_until": 1_000_900}


def test_attempt_state_accepts_valid_state():
    from vault_state import validate_attempt_state

    assert validate_attempt_state(
        {"failures": 2, "locked_until": 1_000_010},
        1_000_000,
    ) == {"failures": 2, "locked_until": 1_000_010.0}
