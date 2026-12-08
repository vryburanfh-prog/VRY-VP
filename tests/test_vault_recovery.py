import hashlib

import pytest
from cryptography.exceptions import InvalidTag

import vault_recovery


def fast_kdf(monkeypatch):
    monkeypatch.setattr(
        vault_recovery,
        "_derive_recovery_key",
        lambda recovery_key, salt: hashlib.sha256(recovery_key.encode("ascii") + salt).digest(),
    )


def test_recovery_envelope_round_trip(fixed_recovery_kdf):
    password = "correct horse battery staple! 2026"

    envelope, recovery_key = vault_recovery.create_recovery_envelope(password)

    assert len(recovery_key) >= 40
    assert vault_recovery.recover_master_password(envelope, recovery_key) == password
    assert envelope.startswith(vault_recovery.MAGIC)


@pytest.fixture
def fixed_recovery_kdf(monkeypatch):
    fast_kdf(monkeypatch)


def test_wrong_recovery_key_fails_authenticated_decryption(monkeypatch):
    def deterministic_kdf(recovery_key, salt):
        return hashlib.sha256(recovery_key.encode("ascii") + salt).digest()

    monkeypatch.setattr(vault_recovery, "_derive_recovery_key", deterministic_kdf)
    envelope, recovery_key = vault_recovery.create_recovery_envelope("a long master password")

    assert deterministic_kdf(recovery_key, envelope[5:21]) != deterministic_kdf(
        recovery_key + "wrong", envelope[5:21]
    )
    with pytest.raises(InvalidTag):
        vault_recovery.recover_master_password(envelope, recovery_key + "wrong")


def test_tampered_recovery_envelope_is_rejected(fixed_recovery_kdf):
    envelope, recovery_key = vault_recovery.create_recovery_envelope("a long master password")
    changed = bytearray(envelope)
    changed[-1] ^= 1

    with pytest.raises(InvalidTag):
        vault_recovery.recover_master_password(bytes(changed), recovery_key)


@pytest.mark.parametrize("password", ["", None, 123])
def test_creation_rejects_invalid_master_password(password):
    with pytest.raises(ValueError, match="master password"):
        vault_recovery.create_recovery_envelope(password)


def test_recovery_rejects_invalid_or_oversized_envelope(fixed_recovery_kdf, monkeypatch):
    with pytest.raises(ValueError, match="Invalid or damaged"):
        vault_recovery.recover_master_password(b"PVRK1", "R" * 45)

    monkeypatch.setattr(vault_recovery, "MAX_RECOVERY_BLOB_BYTES", 40)
    with pytest.raises(ValueError, match="size limit"):
        vault_recovery.recover_master_password(b"PVRK1" + b"x" * 46, "R" * 45)


def test_recovery_rejects_wrong_magic():
    with pytest.raises(ValueError, match="Unsupported"):
        vault_recovery.recover_master_password(b"OTHER" + b"x" * 64, "R" * 45)


def test_recovery_key_must_be_high_entropy_format():
    with pytest.raises(ValueError, match="recovery key"):
        vault_recovery._derive_recovery_key("short", b"S" * 16)
