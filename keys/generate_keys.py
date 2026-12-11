"""SignHub 서비스 A용 RSA-2048 키 쌍을 생성한다.

- 개인키: keys/private_key.pem (PEM, PKCS#8, 암호화하지 않음, 권한 0600)
- 공개키: keys/public_key.pem  (PEM, SubjectPublicKeyInfo)

기존 키는 덮어쓰지 않는다. 한쪽만 있거나 두 키가 짝이 맞지 않으면 오류로 종료한다.
사용법: python keys/generate_keys.py [--dir 경로]
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

PRIVATE_NAME = "private_key.pem"
PUBLIC_NAME = "public_key.pem"
KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537


def _write_exclusive(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, mode)  # umask 영향을 받지 않도록 다시 지정


def _check_existing_pair(private_path: Path, public_path: Path) -> None:
    private_key = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
    public_key = serialization.load_pem_public_key(public_path.read_bytes())
    if not isinstance(private_key, rsa.RSAPrivateKey) or not isinstance(public_key, rsa.RSAPublicKey):
        raise SystemExit("오류: 기존 키가 RSA 키가 아닙니다. keys/ 의 키 파일을 확인하세요.")
    if private_key.key_size != KEY_SIZE:
        raise SystemExit(f"오류: 기존 개인키가 RSA-{KEY_SIZE}가 아닙니다.")
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        raise SystemExit("오류: 기존 개인키와 공개키가 서로 짝이 맞지 않습니다. 키 파일을 확인하세요.")


def main() -> int:
    parser = argparse.ArgumentParser(description="SignHub RSA 키 쌍 생성")
    parser.add_argument("--dir", default=str(Path(__file__).resolve().parent), help="키를 저장할 디렉터리")
    args = parser.parse_args()

    key_dir = Path(args.dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    private_path = key_dir / PRIVATE_NAME
    public_path = key_dir / PUBLIC_NAME

    has_private, has_public = private_path.is_file(), public_path.is_file()
    if has_private and has_public:
        _check_existing_pair(private_path, public_path)
        print("키 쌍이 이미 존재하며 서로 일치합니다. 덮어쓰지 않습니다.")
        return 0
    if has_private or has_public:
        missing = PUBLIC_NAME if has_private else PRIVATE_NAME
        print(f"오류: 키 한쪽만 존재합니다 ({missing} 없음). 기존 파일을 확인한 뒤 다시 실행하세요.", file=sys.stderr)
        return 1

    private_key = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=KEY_SIZE)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    _write_exclusive(private_path, private_pem, 0o600)
    _write_exclusive(public_path, public_pem, 0o644)
    print(f"RSA-{KEY_SIZE} 키 쌍을 생성했습니다: {private_path.name}, {public_path.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
