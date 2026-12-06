"""Password-based file encryption: scrypt key derivation + AES-256-GCM.

File layout: MAGIC (5) | salt (16) | nonce (12) | ciphertext and tag
The original file name is stored inside the encrypted part.
"""
import hashlib
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"FENC1"
HEADER = len(MAGIC) + 16 + 12


class DecryptError(Exception):
    pass


def _key(password, salt):
    return hashlib.scrypt(
        password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32
    )


def encrypt(data, filename, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    name = filename.encode()[:255]
    payload = struct.pack(">H", len(name)) + name + data
    cipher = AESGCM(_key(password, salt)).encrypt(nonce, payload, MAGIC + salt)
    return MAGIC + salt + nonce + cipher


def decrypt(blob, password):
    """Return (original file name, data)."""
    if len(blob) < HEADER + 16 or not blob.startswith(MAGIC):
        raise DecryptError("This is not a file encrypted by SecureFile.")
    salt = blob[5:21]
    nonce = blob[21:HEADER]
    try:
        payload = AESGCM(_key(password, salt)).decrypt(nonce, blob[HEADER:], MAGIC + salt)
    except InvalidTag:
        raise DecryptError("Wrong password, or the file was changed or damaged.") from None
    length = struct.unpack(">H", payload[:2])[0]
    name = payload[2 : 2 + length].decode(errors="ignore")
    return name, payload[2 + length :]
