"""Symmetric encryption for is_secret config values.

The Fernet key is derived from SECRET_KEY (env var) using HKDF, so rotating
SECRET_KEY rotates encryption — existing encrypted values become unreadable
unless re-encrypted. Don't rotate without a re-encryption job.
"""
import base64
import logging

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.fernet import Fernet, InvalidToken

from app.config import settings

logger = logging.getLogger(__name__)


class SecretDecryptError(RuntimeError):
    """Raised when an encrypted system_config value cannot be decrypted.

    Most likely cause: SECRET_KEY has been rotated without re-encrypting
    existing secret rows. The matching plaintext is unrecoverable until
    SECRET_KEY is restored or the secret is overwritten via the admin UI.
    """


def _derive_fernet_key() -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"cve-threat-hunter",
        info=b"system_config.secret",
    )
    raw = hkdf.derive(settings.secret_key.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)


_fernet = Fernet(_derive_fernet_key())


def encrypt_value(plaintext: str) -> str:
    if plaintext == "":
        return ""
    return _fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_value(ciphertext: str) -> str:
    if ciphertext == "":
        return ""
    try:
        return _fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        # Failing closed: never silently return "" — a misconfigured/rotated
        # key would otherwise let the system run with an empty NVD/Groq API
        # key and "succeed" while doing nothing useful.
        logger.error("decrypt_value: InvalidToken — secret cannot be decrypted")
        raise SecretDecryptError(
            "Failed to decrypt a system_config secret. Likely cause: "
            "SECRET_KEY was rotated without re-encrypting secrets."
        ) from exc
