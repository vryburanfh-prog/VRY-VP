"""Offline recovery-key envelope for Personal Vault master-password recovery.

The recovery key is a separately stored, high-entropy secret. This envelope
allows a holder of that key to recover the current master password so the
existing encrypted vault can be re-encrypted under a replacement password.
It must never be stored beside the vault or embedded in the application.
"""
import re
import secrets

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"PVRK1"
AAD = b"PersonalVault:master-password-recovery:v1"
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32
MAX_RECOVERY_BLOB_BYTES = 2048
MAX_MASTER_PASSWORD_BYTES = 1024


def _derive_recovery_key(recovery_key: str, salt: bytes) -> bytes:
    if not isinstance(recovery_key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", recovery_key):
        raise ValueError("Invalid recovery key.")
    if len(salt) != SALT_BYTES:
        raise ValueError("Invalid recovery envelope salt.")
    return hash_secret_raw(
        secret=recovery_key.encode("ascii"),
        salt=salt,
        time_cost=3,
        memory_cost=131072,
        parallelism=2,
        hash_len=KEY_BYTES,
        type=Type.ID,
    )


def create_recovery_envelope(master_password: str) -> tuple[bytes, str]:
    """Return (encrypted recovery envelope, one-time-display recovery key)."""
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("A valid master password is required.")
    plaintext = master_password.encode("utf-8")
    if len(plaintext) > MAX_MASTER_PASSWORD_BYTES:
        raise ValueError("Master password exceeds the supported recovery size.")

    recovery_key = secrets.token_urlsafe(32)
    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    key = _derive_recovery_key(recovery_key, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, AAD)
    return MAGIC + salt + nonce + ciphertext, recovery_key


def recover_master_password(envelope: bytes, recovery_key: str) -> str:
    """Recover the current master password; wrong keys fail authenticated decryption."""
    if not isinstance(envelope, bytes) or len(envelope) < len(MAGIC) + SALT_BYTES + NONCE_BYTES + 17:
        raise ValueError("Invalid or damaged recovery envelope.")
    if len(envelope) > MAX_RECOVERY_BLOB_BYTES:
        raise ValueError("Recovery envelope exceeds the supported size limit.")
    if not envelope.startswith(MAGIC):
        raise ValueError("Unsupported or damaged recovery envelope.")

    offset = len(MAGIC)
    salt = envelope[offset:offset + SALT_BYTES]
    nonce_start = offset + SALT_BYTES
    nonce = envelope[nonce_start:nonce_start + NONCE_BYTES]
    ciphertext = envelope[nonce_start + NONCE_BYTES:]
    key = _derive_recovery_key(recovery_key, salt)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, AAD)
    if not plaintext or len(plaintext) > MAX_MASTER_PASSWORD_BYTES:
        raise ValueError("Recovered master password is invalid.")
    return plaintext.decode("utf-8")
