"""RSA-PSS(SHA-256) 전자서명 생성 및 검증.

두 서비스는 아래의 동일한 파라미터를 사용한다.
- RSA-2048, PSS, MGF1(SHA-256), salt length 32 bytes, 해시 SHA-256
- 원본 바이트를 그대로 sign/verify에 넘긴다 (라이브러리가 SHA-256을 계산한다).
"""

from __future__ import annotations

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_SIZE = 2048
SIGNATURE_SIZE = KEY_SIZE // 8  # 256 bytes
SALT_LENGTH = 32
MAX_DOCUMENT_SIZE = 10 * 1024 * 1024  # 10 MiB
MAX_REQUEST_SIZE = 11 * 1024 * 1024  # 문서 + 서명 + multipart 헤더 여유


class KeyLoadError(RuntimeError):
    pass


def pss_padding() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=SALT_LENGTH)


def _read_key_file(path: str | Path) -> bytes:
    p = Path(path)
    if not p.is_file():
        raise KeyLoadError(f"키 파일이 없습니다: {p} (README의 키 생성 절차를 먼저 실행하세요)")
    return p.read_bytes()


def load_private_key(path: str | Path) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_pem_private_key(_read_key_file(path), password=None)
    except (ValueError, TypeError) as exc:
        raise KeyLoadError(f"개인키를 읽을 수 없습니다: {type(exc).__name__}") from None
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != KEY_SIZE:
        raise KeyLoadError("개인키가 RSA-2048이 아닙니다.")
    return key


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(_read_key_file(path))
    except (ValueError, TypeError) as exc:
        raise KeyLoadError(f"공개키를 읽을 수 없습니다: {type(exc).__name__}") from None
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != KEY_SIZE:
        raise KeyLoadError("공개키가 RSA-2048이 아닙니다.")
    return key


def sign_document(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    return private_key.sign(data, pss_padding(), hashes.SHA256())


def verify_document(public_key: rsa.RSAPublicKey, data: bytes, signature: bytes) -> bool:
    """서명이 일치하면 True, 불일치(InvalidSignature)면 False."""
    try:
        public_key.verify(signature, data, pss_padding(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True
