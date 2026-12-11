"""SignHub `.env` 파일을 랜덤 비밀값으로 생성한다.

이미 `.env`가 있으면 덮어쓰지 않고, 빠진 항목만 추가한다.
값은 화면에 출력하지 않는다.
사용법: python scripts/init_env.py
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_PATH = ROOT / ".env"


def _defaults() -> dict[str, str]:
    return {
        "KEYCLOAK_ADMIN_USERNAME": "admin",
        "KEYCLOAK_ADMIN_PASSWORD": secrets.token_urlsafe(18),
        # 사람이 입력할 값이므로 다소 짧게
        "SIGNHUB_TEST_USER_PASSWORD": secrets.token_urlsafe(12),
        "SIGN_CLIENT_SECRET": secrets.token_urlsafe(32),
        "VERIFY_CLIENT_SECRET": secrets.token_urlsafe(32),
        "SERVICE_A_SECRET_KEY": secrets.token_urlsafe(48),
        "SERVICE_B_SECRET_KEY": secrets.token_urlsafe(48),
    }


def _read_keys(path: Path) -> set[str]:
    keys = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            keys.add(line.split("=", 1)[0].strip())
    return keys


def main() -> int:
    defaults = _defaults()
    if ENV_PATH.exists():
        existing = _read_keys(ENV_PATH)
        missing = [k for k in defaults if k not in existing]
        if not missing:
            print(".env가 이미 존재하며 필요한 항목이 모두 있습니다. 변경하지 않습니다.")
            return 0
        with ENV_PATH.open("a", encoding="utf-8") as f:
            f.write("\n" + "".join(f"{k}={defaults[k]}\n" for k in missing))
        print(f".env에 빠진 항목 {len(missing)}개를 추가했습니다: {', '.join(missing)}")
        return 0

    content = "# SignHub 로컬 비밀값 — Git에 커밋하지 마세요.\n" + "".join(
        f"{k}={v}\n" for k, v in defaults.items()
    )
    fd = os.open(ENV_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
    print(".env를 생성했습니다. 테스트 사용자 비밀번호는 .env의 SIGNHUB_TEST_USER_PASSWORD 값입니다.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
