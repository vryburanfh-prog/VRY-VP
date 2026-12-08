"""Pure startup and payload validation for Personal Vault.

This module deliberately has no UI or storage side effects so safety
decisions can be tested without starting the desktop application.
"""

import json
import math
import re


MAX_VAULT_PAYLOAD_BYTES = 50 * 1024 * 1024
MAX_ENTRIES = 10_000
ENTRY_FIELD_LIMITS = {
    "category": 100,
    "title": 200,
    "website": 2_048,
    "username": 1_024,
    "password": 4_096,  # nosec B105 - numeric field-size limit, not a credential
    "notes": 10_000,
}


def vault_setup_state(config_exists: bool, vault_exists: bool) -> str:
    """Return 'new', 'existing', or 'incomplete' for the two required files.

    A partially present vault is never treated as a first-time installation.
    """
    if not config_exists and not vault_exists:
        return "new"
    if config_exists and vault_exists:
        return "existing"
    return "incomplete"


def validate_vault_payload(payload: object) -> dict:
    """Validate the decrypted vault's structure and bound attacker-controlled sizes.

    The accepted shape remains compatible with existing PVLT2/PVLT3 vaults.
    Unknown top-level metadata is retained for forward compatibility.
    """
    if not isinstance(payload, dict):
        raise ValueError("Vault payload must be a JSON object.")

    secret = payload.get("totp_secret")
    if not isinstance(secret, str) or not re.fullmatch(r"[A-Z2-7]{16,64}", secret):
        raise ValueError("Vault authenticator configuration is invalid.")

    entries = payload.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Vault account list is missing or invalid.")
    if len(entries) > MAX_ENTRIES:
        raise ValueError("Vault contains more accounts than the supported limit.")

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Account {index + 1} must be an object.")
        for field, limit in ENTRY_FIELD_LIMITS.items():
            value = entry.get(field, "")
            if not isinstance(value, str):
                raise ValueError(f"Account {index + 1} has an invalid {field} field.")
            if len(value) > limit:
                raise ValueError(f"Account {index + 1} exceeds the {field} length limit.")

    try:
        serialized = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("Vault payload contains unsupported data.") from exc
    if len(serialized) > MAX_VAULT_PAYLOAD_BYTES:
        raise ValueError("Vault payload exceeds the supported size limit.")

    return payload


def clipboard_matches_expected(current_text: str, expected_text: str | None) -> bool:
    """Return whether the clipboard still contains the value copied by the vault."""
    return expected_text is not None and current_text == expected_text


def validate_attempt_state(state: object, now: float) -> dict:
    """Validate local throttling state; malformed persisted data fails closed."""
    if not isinstance(state, dict):
        raise ValueError("Authentication attempt state must be an object.")
    failures = state.get("failures")
    locked_until = state.get("locked_until")
    if isinstance(failures, bool) or not isinstance(failures, int) or not 0 <= failures <= 1_000_000:
        raise ValueError("Authentication failure count is invalid.")
    if isinstance(locked_until, bool) or not isinstance(locked_until, (int, float)):
        raise ValueError("Authentication lock timestamp is invalid.")
    if not math.isfinite(locked_until) or locked_until < 0:
        raise ValueError("Authentication lock timestamp is invalid.")
    return {
        "failures": failures,
        "locked_until": min(float(locked_until), now + 900),
    }
