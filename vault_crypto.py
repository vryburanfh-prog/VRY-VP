"""Cryptographic file format primitives for Personal Vault.

PVLT2 is retained for read compatibility; new writes use PVLT3.
"""

import json
import secrets

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vault_state import MAX_VAULT_PAYLOAD_BYTES, validate_vault_payload

MAX_VAULT_FILE_BYTES = MAX_VAULT_PAYLOAD_BYTES + 49

MAGIC_V2 = b"PVLT2"
MAGIC_V3 = b"PVLT3"
AAD_V2 = b"PersonalVault:portable:v2"
AAD_V3 = b"PersonalVault:portable:v3"


def derive_key(password: str, salt: bytes, version: int = 3) -> bytes:
    if version not in (2, 3):
        raise ValueError("Unsupported vault version.")
    if len(salt) != 16:
        raise ValueError("Invalid vault salt.")
    if not isinstance(password, str) or not password:
        raise ValueError("Invalid master password.")
    memory_cost = 65536 if version == 2 else 131072
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=memory_cost,
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )


def encrypt_payload(payload: dict, password: str, salt: bytes) -> bytes:
    validate_vault_payload(payload)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_VAULT_PAYLOAD_BYTES:
        raise ValueError("Vault payload exceeds the supported size limit.")
    key = derive_key(password, salt, version=3)
    nonce = secrets.token_bytes(12)
    return MAGIC_V3 + salt + nonce + AESGCM(key).encrypt(nonce, raw, AAD_V3)


def decrypt_payload(blob: bytes, password: str) -> tuple[dict, bytes, int]:
    if not isinstance(blob, bytes) or len(blob) < 49:
        raise ValueError("Invalid or damaged vault file.")
    if len(blob) > MAX_VAULT_FILE_BYTES:
        raise ValueError("Vault file exceeds the supported size limit.")
    if blob.startswith(MAGIC_V2):
        version, aad = 2, AAD_V2
    elif blob.startswith(MAGIC_V3):
        version, aad = 3, AAD_V3
    else:
        raise ValueError("Unsupported or damaged vault file.")
    salt, nonce, ciphertext = blob[5:21], blob[21:33], blob[33:]
    if len(ciphertext) > MAX_VAULT_PAYLOAD_BYTES + 16:
        raise ValueError("Vault file exceeds the supported size limit.")
    key = derive_key(password, salt, version=version)
    raw = AESGCM(key).decrypt(nonce, ciphertext, aad)
    if len(raw) > MAX_VAULT_PAYLOAD_BYTES:
        raise ValueError("Vault payload exceeds the supported size limit.")
    payload = validate_vault_payload(json.loads(raw.decode("utf-8")))
    return payload, salt, version
