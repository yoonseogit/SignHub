"""테스트 공통 fixture.

인증 테스트는 테스트용 RSA 키로 서명한 ID token / logout_token과 모의 토큰 응답을 사용한다.
이는 실제 Keycloak 연동 검증(docs/test-results.md)을 대체하지 않는다.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "common"))

from signhub_common.config import ServiceConfig  # noqa: E402
from signhub_common.oidc import BACKCHANNEL_LOGOUT_EVENT, JwksProvider, build_metadata  # noqa: E402

ISSUER = "http://localhost:8080/realms/signhub"
PUBLIC_BASE = "http://localhost:8080"
INTERNAL_BASE = "http://keycloak:8080"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


service_a_module = _load_module("service_a_app", ROOT / "service-a" / "app.py")
service_b_module = _load_module("service_b_app", ROOT / "service-b" / "app.py")


@pytest.fixture(scope="session")
def rsa_keys(tmp_path_factory) -> Path:
    """keys/generate_keys.py로 생성한 서명용 키 쌍 디렉터리."""
    key_dir = tmp_path_factory.mktemp("keys")
    subprocess.run([sys.executable, str(ROOT / "keys" / "generate_keys.py"), "--dir", str(key_dir)], check=True)
    return key_dir


@pytest.fixture(scope="session")
def idp_key() -> RSAKey:
    """Keycloak 역할을 하는 테스트용 토큰 서명 키."""
    return RSAKey.generate_key(2048, parameters={"kid": "test-kid", "alg": "RS256", "use": "sig"})


@pytest.fixture(scope="session")
def attacker_key() -> RSAKey:
    return RSAKey.generate_key(2048, parameters={"kid": "test-kid", "alg": "RS256", "use": "sig"})


def raw_discovery() -> dict:
    base = f"{ISSUER}/protocol/openid-connect"
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{base}/auth",
        "token_endpoint": f"{base}/token",
        "userinfo_endpoint": f"{base}/userinfo",
        "jwks_uri": f"{base}/certs",
        "end_session_endpoint": f"{base}/logout",
        "id_token_signing_alg_values_supported": ["RS256", "HS256", "none"],
    }


class TokenFactory:
    def __init__(self, key: RSAKey):
        self.key = key

    def sign(self, claims: dict, key: RSAKey | None = None, alg: str = "RS256") -> str:
        k = key or self.key
        return jwt.encode({"alg": alg, "kid": k.kid, "typ": "JWT"}, claims, k, algorithms=[alg])

    def id_token(self, *, client_id: str, nonce: str, sid: str = "kc-sid-1", sub: str = "user-123", **overrides) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": client_id,
            "azp": client_id,
            "sub": sub,
            "sid": sid,
            "preferred_username": "student",
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return self.sign(claims)

    def logout_token(self, *, client_id: str, sid: str = "kc-sid-1", sub: str = "user-123", key=None, **overrides) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": client_id,
            "sub": sub,
            "sid": sid,
            "iat": now,
            "exp": now + 120,
            "jti": str(uuid.uuid4()),
            "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return self.sign(claims, key=key)


@pytest.fixture(scope="session")
def tokens(idp_key) -> TokenFactory:
    return TokenFactory(idp_key)


def make_config(service_id: str) -> ServiceConfig:
    port = 5001 if service_id == "a" else 5002
    other = 5002 if service_id == "a" else 5001
    return ServiceConfig(
        service_id=service_id,
        app_base_url=f"http://localhost:{port}",
        other_service_url=f"http://localhost:{other}",
        client_id="sign-service" if service_id == "a" else "verify-service",
        client_secret=f"test-secret-{service_id}",
        secret_key=f"test-flask-secret-{service_id}-" + "x" * 32,
        session_cookie_name=f"signhub_{service_id}_session",
        issuer=ISSUER,
        public_base=PUBLIC_BASE,
        internal_base=INTERNAL_BASE,
        session_lifetime=300,
        port=port,
    )


def _metadata(idp_key: RSAKey) -> tuple[dict, JwksProvider]:
    jwks = {"keys": [idp_key.as_dict(private=False)]}
    metadata = build_metadata(raw_discovery(), issuer=ISSUER, public_base=PUBLIC_BASE, internal_base=INTERNAL_BASE)
    metadata["jwks"] = jwks  # Authlib가 네트워크 대신 이 JWKS를 사용
    return metadata, JwksProvider(lambda: jwks)


@pytest.fixture
def app_a(rsa_keys, idp_key):
    metadata, jwks = _metadata(idp_key)
    app = service_a_module.create_app(make_config("a"), key_path=str(rsa_keys / "private_key.pem"), metadata=metadata, jwks=jwks)
    app.config["TESTING"] = False
    return app


@pytest.fixture
def app_b(rsa_keys, idp_key):
    metadata, jwks = _metadata(idp_key)
    app = service_b_module.create_app(make_config("b"), key_path=str(rsa_keys / "public_key.pem"), metadata=metadata, jwks=jwks)
    return app


def start_login(client):
    """/login → Keycloak authorize URL의 쿼리 파라미터를 반환한다."""
    resp = client.get("/login")
    assert resp.status_code == 302
    location = resp.headers["Location"]
    return location, {k: v[0] for k, v in parse_qs(urlparse(location).query).items()}


def login(app, client, tokens: TokenFactory, monkeypatch, *, sid="kc-sid-1", sub="user-123", id_token_overrides=None):
    """모의 토큰 엔드포인트로 전체 로그인 콜백을 수행한다."""
    auth = app.extensions["signhub_auth"]
    _, params = start_login(client)
    client_id = auth.config.client_id
    claims = {"nonce": params["nonce"], "sid": sid, "sub": sub}
    claims.update(id_token_overrides or {})
    id_token = tokens.id_token(client_id=client_id, **claims)

    def fake_fetch_access_token(redirect_uri=None, **kwargs):
        assert kwargs.get("code_verifier"), "PKCE code_verifier가 토큰 요청에 포함되어야 한다"
        return {"access_token": "test-access", "token_type": "Bearer", "expires_in": 300, "id_token": id_token}

    monkeypatch.setattr(auth.client, "fetch_access_token", fake_fetch_access_token)
    return client.get(f"/callback?code=test-code&state={params['state']}")


def csrf_of(app, client) -> str:
    auth = app.extensions["signhub_auth"]
    with client.session_transaction() as sess:
        session_id = sess.get("app_session_id")
    return auth.store.get(session_id).csrf_token
