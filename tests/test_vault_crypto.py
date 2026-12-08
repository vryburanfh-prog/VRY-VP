import json

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import vault_crypto


SALT = b"0123456789abcdef"
KEY = b"K" * 32
PAYLOAD = {
    "totp_secret": "A" * 32,
    "entries": [
        {
            "category": "Work",
            "title": "Example",
            "website": "https://example.test",
            "username": "person",
            "password": "a long test password",
            "notes": "test record",
        }
    ],
}


@pytest.fixture
def fixed_key(monkeypatch):
    monkeypatch.setattr(vault_crypto, "derive_key", lambda password, salt, version=3: KEY)


def test_pvlt3_round_trip_preserves_payload_and_salt(fixed_key):
    blob = vault_crypto.encrypt_payload(PAYLOAD, "test master password", SALT)

    restored, salt, version = vault_crypto.decrypt_payload(blob, "test master password")

    assert restored == PAYLOAD
    assert salt == SALT
    assert version == 3
    assert blob.startswith(vault_crypto.MAGIC_V3)


def test_wrong_password_fails_authentication(monkeypatch):
    monkeypatch.setattr(
        vault_crypto,
        "derive_key",
        lambda password, salt, version=3: KEY if password == "right" else b"Z" * 32,
    )
    blob = vault_crypto.encrypt_payload(PAYLOAD, "right", SALT)

    with pytest.raises(InvalidTag):
        vault_crypto.decrypt_payload(blob, "wrong")


def test_ciphertext_tampering_is_rejected(fixed_key):
    blob = bytearray(vault_crypto.encrypt_payload(PAYLOAD, "password", SALT))
    blob[-1] ^= 0x01

    with pytest.raises(InvalidTag):
        vault_crypto.decrypt_payload(bytes(blob), "password")


def test_header_tampering_is_rejected(fixed_key):
    blob = bytearray(vault_crypto.encrypt_payload(PAYLOAD, "password", SALT))
    blob[0] ^= 0x01

    with pytest.raises(ValueError, match="Unsupported"):
        vault_crypto.decrypt_payload(bytes(blob), "password")


def test_truncated_or_unknown_format_is_rejected():
    with pytest.raises(ValueError, match="Invalid or damaged"):
        vault_crypto.decrypt_payload(b"PVLT3", "password")
    with pytest.raises(ValueError, match="Unsupported or damaged"):
        vault_crypto.decrypt_payload(b"OTHER" + b"x" * 60, "password")


def test_pvlt2_legacy_file_remains_readable_with_versioned_argon2id():
    # Construct an isolated, non-sensitive PVLT2 compatibility fixture using
    # the actual legacy KDF parameters and authenticated-data domain.
    password = "legacy compatibility test password"
    nonce = b"N" * 12
    raw = json.dumps(PAYLOAD, ensure_ascii=False).encode("utf-8")
    legacy_key = vault_crypto.derive_key(password, SALT, version=2)
    ciphertext = AESGCM(legacy_key).encrypt(nonce, raw, vault_crypto.AAD_V2)
    legacy_blob = vault_crypto.MAGIC_V2 + SALT + nonce + ciphertext

    restored, salt, version = vault_crypto.decrypt_payload(legacy_blob, password)

    assert restored == PAYLOAD
    assert salt == SALT
    assert version == 2


def test_encryption_rejects_invalid_payload_before_writing(fixed_key):
    invalid = {"totp_secret": "not-base32", "entries": []}

    with pytest.raises(ValueError, match="authenticator"):
        vault_crypto.encrypt_payload(invalid, "password", SALT)


def test_encryption_rejects_invalid_salt():
    with pytest.raises(ValueError, match="salt"):
        vault_crypto.derive_key("password", b"short", version=3)


def test_unsupported_kdf_version_is_rejected():
    with pytest.raises(ValueError, match="Unsupported"):
        vault_crypto.derive_key("password", SALT, version=4)


@pytest.mark.parametrize(("version", "memory_cost"), [(2, 65536), (3, 131072)])
def test_argon2id_parameters_are_versioned(monkeypatch, version, memory_cost):
    captured = {}

    def fake_hash_secret_raw(**kwargs):
        captured.update(kwargs)
        return KEY

    monkeypatch.setattr(vault_crypto, "hash_secret_raw", fake_hash_secret_raw)

    assert vault_crypto.derive_key("a master passphrase", SALT, version) == KEY
    assert captured["secret"] == b"a master passphrase"
    assert captured["salt"] == SALT
    assert captured["time_cost"] == 3
    assert captured["memory_cost"] == memory_cost
    assert captured["parallelism"] == 2
    assert captured["hash_len"] == 32
    assert captured["type"] == vault_crypto.Type.ID


@pytest.mark.parametrize("password", ["", None, 123])
def test_key_derivation_rejects_invalid_password(password):
    with pytest.raises(ValueError, match="master password"):
        vault_crypto.derive_key(password, SALT, version=3)


def test_decrypt_rejects_oversized_file_before_key_derivation(monkeypatch):
    monkeypatch.setattr(vault_crypto, "MAX_VAULT_FILE_BYTES", 50)
    monkeypatch.setattr(
        vault_crypto,
        "derive_key",
        lambda *args, **kwargs: pytest.fail("KDF must not run for oversized input"),
    )

    with pytest.raises(ValueError, match="supported size limit"):
        vault_crypto.decrypt_payload(vault_crypto.MAGIC_V3 + b"x" * 50, "password")
