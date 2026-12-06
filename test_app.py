import io
import os

import pytest

from app import MAX_FILE, app
from crypto_utils import DecryptError, decrypt, encrypt

PW = "StrongPass123"


def send(url, data, name, password=PW, **extra):
    return app.test_client().post(
        url,
        data={"file": (io.BytesIO(data), name), "password": password, **extra},
        content_type="multipart/form-data",
    )


def test_round_trip_through_web():
    original = os.urandom(5000)
    enc = send("/encrypt", original, "notes.pdf", confirm=PW)
    assert enc.status_code == 200 and "notes.pdf.enc" in enc.headers["Content-Disposition"]
    dec = send("/decrypt", enc.data, "notes.pdf.enc")
    assert dec.data == original and "notes.pdf" in dec.headers["Content-Disposition"]


def test_wrong_password():
    blob = encrypt(b"secret", "a.txt", PW)
    r = send("/decrypt", blob, "a.txt.enc", "WrongPass999")
    assert r.status_code == 400 and b"Wrong password" in r.data


def test_tampering_detected():
    blob = bytearray(encrypt(b"secret", "a.txt", PW))
    blob[-1] ^= 1
    with pytest.raises(DecryptError):
        decrypt(bytes(blob), PW)


def test_same_file_encrypts_differently():
    assert encrypt(b"x", "a", PW) != encrypt(b"x", "a", PW)


def test_password_mismatch_and_not_encrypted():
    assert send("/encrypt", b"x", "a.txt", confirm="Different123").status_code == 400
    assert send("/decrypt", b"plain text", "a.txt").status_code == 400


def test_size_limit_and_largest_file():
    assert send("/encrypt", b"0" * (MAX_FILE + 1), "big", confirm=PW).status_code in (400, 413)
    enc = send("/encrypt", b"0" * MAX_FILE, "max.bin", confirm=PW)
    assert send("/decrypt", enc.data, "max.bin.enc").data == b"0" * MAX_FILE


def test_health():
    assert app.test_client().get("/health").json == {"status": "ok"}
