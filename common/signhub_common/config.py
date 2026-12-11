"""환경변수 기반 서비스 설정."""

from __future__ import annotations

import os
from dataclasses import dataclass


class ConfigError(RuntimeError):
    pass


def _require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"필수 환경변수 {name}가 설정되지 않았습니다.")
    return value


@dataclass(frozen=True)
class ServiceConfig:
    service_id: str  # "a" 또는 "b"
    app_base_url: str  # 브라우저 기준 앱 주소, 예: http://localhost:5001
    other_service_url: str
    client_id: str
    client_secret: str
    secret_key: str
    session_cookie_name: str
    issuer: str  # canonical issuer, 예: http://localhost:8080/realms/signhub
    public_base: str  # 브라우저용 Keycloak 주소, 예: http://localhost:8080
    internal_base: str  # 컨테이너 내부 Keycloak 주소, 예: http://keycloak:8080
    session_lifetime: int = 300
    port: int = 5000

    @property
    def redirect_uri(self) -> str:
        return f"{self.app_base_url}/callback"

    @property
    def post_logout_redirect_uri(self) -> str:
        return f"{self.app_base_url}/logged-out"

    @classmethod
    def from_env(cls) -> "ServiceConfig":
        return cls(
            service_id=_require("SERVICE_ID"),
            app_base_url=_require("APP_BASE_URL").rstrip("/"),
            other_service_url=_require("OTHER_SERVICE_URL").rstrip("/"),
            client_id=_require("OIDC_CLIENT_ID"),
            client_secret=_require("OIDC_CLIENT_SECRET"),
            secret_key=_require("FLASK_SECRET_KEY"),
            session_cookie_name=_require("SESSION_COOKIE_NAME"),
            issuer=_require("OIDC_ISSUER").rstrip("/"),
            public_base=_require("OIDC_PUBLIC_BASE").rstrip("/"),
            internal_base=_require("OIDC_INTERNAL_BASE").rstrip("/"),
            session_lifetime=int(os.environ.get("SESSION_LIFETIME_SECONDS", "300")),
            port=int(os.environ.get("PORT", "5000")),
        )
