"""전자서명(RSA-PSS/SHA-256), 키 생성, 서명/검증 엔드포인트 테스트."""

from __future__ import annotations

import io
import os
import shutil
import stat
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from conftest import ROOT, csrf_of, login
from signhub_common.crypto import (
    MAX_DOCUMENT_SIZE,
    SIGNATURE_SIZE,
    load_private_key,
    load_public_key,
    sign_document,
    verify_document,
)

GEN = [sys.executable, str(ROOT / "keys" / "generate_keys.py")]
DOC = "SignHub 테스트 문서\n".encode("utf-8") * 50


def flip(data: bytes, index: int = 0) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


# --- 키 생성 스크립트 -------------------------------------------------------

def test_generate_keys_formats_and_permissions(tmp_path):
    subprocess.run([*GEN, "--dir", str(tmp_path)], check=True, capture_output=True)
    priv_pem = (tmp_path / "private_key.pem").read_bytes()
    pub_pem = (tmp_path / "public_key.pem").read_bytes()
    assert priv_pem.startswith(b"-----BEGIN PRIVATE KEY-----")  # PKCS#8, 비암호화
    assert pub_pem.startswith(b"-----BEGIN PUBLIC KEY-----")  # SubjectPublicKeyInfo
    priv = load_private_key(tmp_path / "private_key.pem")
    assert priv.key_size == 2048
    assert priv.private_numbers().public_numbers.e == 65537
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "private_key.pem").stat().st_mode) == 0o600


def test_generate_keys_does_not_overwrite(tmp_path):
    subprocess.run([*GEN, "--dir", str(tmp_path)], check=True, capture_output=True)
    before = (tmp_path / "private_key.pem").read_bytes()
    result = subprocess.run([*GEN, "--dir", str(tmp_path)], capture_output=True, text=True)
    assert result.returncode == 0
    assert (tmp_path / "private_key.pem").read_bytes() == before


def test_generate_keys_fails_when_only_one_exists(tmp_path):
    subprocess.run([*GEN, "--dir", str(tmp_path)], check=True, capture_output=True)
    (tmp_path / "public_key.pem").unlink()
    result = subprocess.run([*GEN, "--dir", str(tmp_path)], capture_output=True, text=True)
    assert result.returncode != 0
    assert not (tmp_path / "public_key.pem").exists()


def test_generate_keys_fails_on_mismatched_pair(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    subprocess.run([*GEN, "--dir", str(a)], check=True, capture_output=True)
    subprocess.run([*GEN, "--dir", str(b)], check=True, capture_output=True)
    shutil.copy(b / "public_key.pem", a / "public_key.pem")
    result = subprocess.run([*GEN, "--dir", str(a)], capture_output=True, text=True)
    assert result.returncode != 0


# --- 서명/검증 함수 ---------------------------------------------------------

@pytest.fixture
def keypair(rsa_keys):
    return load_private_key(rsa_keys / "private_key.pem"), load_public_key(rsa_keys / "public_key.pem")


def test_sign_and_verify(keypair):
    priv, pub = keypair
    sig = sign_document(priv, DOC)
    assert len(sig) == SIGNATURE_SIZE == 256
    assert verify_document(pub, DOC, sig)


def test_pss_is_randomized_but_both_verify(keypair):
    priv, pub = keypair
    s1, s2 = sign_document(priv, DOC), sign_document(priv, DOC)
    assert s1 != s2  # PSS salt
    assert verify_document(pub, DOC, s1) and verify_document(pub, DOC, s2)


def test_uses_pss_sha256_salt32_parameters(keypair):
    """명세의 파라미터(MGF1-SHA256, salt 32)로 직접 검증해도 통과해야 한다."""
    priv, pub = keypair
    sig = sign_document(priv, DOC)
    pub.verify(sig, DOC, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())


def test_empty_document_is_valid(keypair):
    priv, pub = keypair
    assert verify_document(pub, b"", sign_document(priv, b""))


def test_tampered_document_fails(keypair):  # T10
    priv, pub = keypair
    sig = sign_document(priv, DOC)
    assert not verify_document(pub, flip(DOC, 10), sig)


def test_tampered_signature_fails(keypair):  # T11
    priv, pub = keypair
    sig = sign_document(priv, DOC)
    assert not verify_document(pub, DOC, flip(sig, 100))


def test_other_public_key_fails(keypair):
    priv, _ = keypair
    other_pub = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    assert not verify_document(other_pub, DOC, sign_document(priv, DOC))


# --- 엔드포인트 (T08~T11) ---------------------------------------------------

@pytest.fixture
def client_a(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    assert login(app_a, client, tokens, monkeypatch).status_code == 302
    return client


@pytest.fixture
def client_b(app_b, tokens, monkeypatch):
    client = app_b.test_client()
    assert login(app_b, client, tokens, monkeypatch).status_code == 302
    return client


def sign_via_a(app_a, client_a, data: bytes) -> bytes:
    resp = client_a.post(
        "/sign",
        data={"csrf_token": csrf_of(app_a, client_a), "document": (io.BytesIO(data), "doc.txt")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    return resp


def verify_via_b(app_b, client_b, data: bytes, sig: bytes):
    return client_b.post(
        "/verify",
        data={
            "csrf_token": csrf_of(app_b, client_b),
            "document": (io.BytesIO(data), "doc.txt"),
            "signature": (io.BytesIO(sig), "signature.sig"),
        },
        content_type="multipart/form-data",
    )


def test_t08_sign_downloads_256_byte_signature(app_a, client_a):
    resp = sign_via_a(app_a, client_a, DOC)
    assert resp.mimetype == "application/octet-stream"
    assert resp.headers["Content-Disposition"] == 'attachment; filename="signature.sig"'
    assert len(resp.data) == 256


def test_t09_t10_t11_end_to_end(app_a, client_a, app_b, client_b):
    sig = sign_via_a(app_a, client_a, DOC).data

    ok = verify_via_b(app_b, client_b, DOC, sig)  # T09
    assert ok.status_code == 200
    assert "검증 성공" in ok.get_data(as_text=True)

    bad_doc = verify_via_b(app_b, client_b, flip(DOC, 0), sig)  # T10
    assert bad_doc.status_code == 200
    assert "검증 실패" in bad_doc.get_data(as_text=True)

    bad_sig = verify_via_b(app_b, client_b, DOC, flip(sig, 255))  # T11
    assert bad_sig.status_code == 200
    assert "검증 실패" in bad_sig.get_data(as_text=True)


def test_sign_empty_file_allowed(app_a, client_a, app_b, client_b):
    sig = sign_via_a(app_a, client_a, b"").data
    assert "검증 성공" in verify_via_b(app_b, client_b, b"", sig).get_data(as_text=True)


def test_sign_missing_file_400(app_a, client_a):
    resp = client_a.post("/sign", data={"csrf_token": csrf_of(app_a, client_a)}, content_type="multipart/form-data")
    assert resp.status_code == 400
    assert "문서 파일을 선택하세요" in resp.get_data(as_text=True)


def test_sign_oversize_document_413(app_a, client_a):
    big = b"\0" * (MAX_DOCUMENT_SIZE + 1)
    resp = client_a.post(
        "/sign",
        data={"csrf_token": csrf_of(app_a, client_a), "document": (io.BytesIO(big), "big.bin")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 413


def test_sign_exactly_10mib_allowed(app_a, client_a):
    data = b"\1" * MAX_DOCUMENT_SIZE
    resp = sign_via_a(app_a, client_a, data)
    assert len(resp.data) == 256


def test_request_over_total_limit_413(app_a, client_a):
    huge = b"\0" * (11 * 1024 * 1024 + 10)
    resp = client_a.post(
        "/sign",
        data={"csrf_token": csrf_of(app_a, client_a), "document": (io.BytesIO(huge), "huge.bin")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 413


def test_verify_missing_signature_400(app_b, client_b):
    resp = client_b.post(
        "/verify",
        data={"csrf_token": csrf_of(app_b, client_b), "document": (io.BytesIO(DOC), "doc.txt")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert "전자서명 파일을 선택하세요" in resp.get_data(as_text=True)


@pytest.mark.parametrize("length", [0, 255, 257, 512])
def test_verify_wrong_signature_length_400(app_b, client_b, length):
    resp = verify_via_b(app_b, client_b, DOC, b"\0" * length)
    assert resp.status_code == 400
    assert "256바이트" in resp.get_data(as_text=True)


def test_verify_html_escapes_nothing_from_file(app_a, client_a, app_b, client_b):
    """파일 내용은 HTML로 렌더링되지 않는다."""
    payload = b"<script>alert(1)</script>"
    sig = sign_via_a(app_a, client_a, payload).data
    body = verify_via_b(app_b, client_b, payload, sig).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
