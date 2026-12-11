"""Keycloak OIDC discovery, JWKS 조회, Back-Channel logout_token 검증.

주소 분리 원칙
- 브라우저가 이동하는 authorization/end-session endpoint와 토큰 검증용 issuer는
  canonical 주소(http://localhost:8080/...)를 그대로 사용한다.
- Flask 서버가 직접 호출하는 discovery/token/JWKS/userinfo 등은 컨테이너 내부 주소
  (http://keycloak:8080/...)로 바꾼다. 컨테이너 안의 localhost는 Keycloak이 아니기 때문이다.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable

import requests
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError, JoseError
from joserfc.jwk import KeySet

log = logging.getLogger(__name__)

ALLOWED_ALGORITHMS = ["RS256"]
BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

# 서버 간 호출에 쓰는 endpoint만 내부 주소로 바꾼다.
SERVER_SIDE_ENDPOINTS = (
    "token_endpoint",
    "jwks_uri",
    "userinfo_endpoint",
    "introspection_endpoint",
    "revocation_endpoint",
)


class DiscoveryError(RuntimeError):
    pass


def _to_internal(url: str, public_base: str, internal_base: str) -> str:
    if url.startswith(public_base + "/"):
        return internal_base + url[len(public_base):]
    return url


def build_metadata(raw: dict[str, Any], *, issuer: str, public_base: str, internal_base: str) -> dict[str, Any]:
    """discovery 응답을 검증하고 서버 측 endpoint만 내부 주소로 바꾼 metadata를 만든다."""
    if raw.get("issuer") != issuer:
        raise DiscoveryError(
            f"discovery issuer 불일치: 기대값 {issuer!r}, 실제값 {raw.get('issuer')!r}. "
            "Keycloak KC_HOSTNAME 설정을 확인하세요."
        )
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri", "end_session_endpoint"):
        if not raw.get(key):
            raise DiscoveryError(f"discovery 응답에 {key}가 없습니다.")

    metadata = dict(raw)
    for key in SERVER_SIDE_ENDPOINTS:
        if metadata.get(key):
            metadata[key] = _to_internal(metadata[key], public_base, internal_base)
    # 허용 서명 알고리즘을 명시적으로 제한한다.
    metadata["id_token_signing_alg_values_supported"] = list(ALLOWED_ALGORITHMS)
    return metadata


def discover(
    *,
    issuer: str,
    public_base: str,
    internal_base: str,
    timeout_total: float = 180.0,
    http_get: Callable[..., requests.Response] = requests.get,
) -> dict[str, Any]:
    """Keycloak이 준비될 때까지 discovery를 재시도한다 (지수 백오프, 전체 시간 제한)."""
    url = _to_internal(issuer, public_base, internal_base) + "/.well-known/openid-configuration"
    deadline = time.monotonic() + timeout_total
    delay = 1.0
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = http_get(url, timeout=5)
            resp.raise_for_status()
            metadata = build_metadata(resp.json(), issuer=issuer, public_base=public_base, internal_base=internal_base)
            log.info("OIDC discovery 완료 (issuer=%s)", issuer)
            return metadata
        except DiscoveryError:
            raise
        except (requests.RequestException, ValueError) as exc:
            last_error = exc
            log.warning("Keycloak discovery 대기 중 (%s). %.0f초 후 재시도", type(exc).__name__, delay)
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise DiscoveryError(f"Keycloak discovery 실패: {type(last_error).__name__ if last_error else 'timeout'}")


class JwksProvider:
    """JWKS를 캐시하고, 모르는 kid가 나오면 한 번 다시 가져온다 (키 회전 대응)."""

    def __init__(self, fetch: Callable[[], dict[str, Any]], min_refresh_interval: float = 10.0):
        self._fetch = fetch
        self._lock = threading.Lock()
        self._jwks: dict[str, Any] | None = None
        self._fetched_at = 0.0
        self._min_refresh_interval = min_refresh_interval

    def get(self, force: bool = False) -> KeySet:
        with self._lock:
            now = time.monotonic()
            if self._jwks is None or (force and now - self._fetched_at >= self._min_refresh_interval):
                self._jwks = self._fetch()
                self._fetched_at = now
            return KeySet.import_key_set(self._jwks)


def http_jwks_fetcher(jwks_uri: str) -> Callable[[], dict[str, Any]]:
    def fetch() -> dict[str, Any]:
        resp = requests.get(jwks_uri, timeout=5)
        resp.raise_for_status()
        return resp.json()

    return fetch


class LogoutTokenError(Exception):
    """검증 실패. 메시지에는 토큰 내용을 넣지 않는다."""


class LogoutTokenValidator:
    """OpenID Connect Back-Channel Logout 1.0의 logout_token 검증."""

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        jwks: JwksProvider,
        max_age: int = 300,
        leeway: int = 60,
        clock: Callable[[], float] = time.time,
    ):
        self.issuer = issuer
        self.client_id = client_id
        self.jwks = jwks
        self.max_age = max_age
        self.leeway = leeway
        self._clock = clock
        self._seen_jti: dict[str, float] = {}
        self._lock = threading.Lock()

    def _decode(self, token: str):
        try:
            return jwt.decode(token, self.jwks.get(), algorithms=ALLOWED_ALGORITHMS)
        except InvalidKeyIdError:
            try:
                return jwt.decode(token, self.jwks.get(force=True), algorithms=ALLOWED_ALGORITHMS)
            except (JoseError, ValueError) as exc:
                raise LogoutTokenError(f"서명 검증 실패: {type(exc).__name__}") from None
        except (JoseError, ValueError) as exc:
            raise LogoutTokenError(f"서명 검증 실패: {type(exc).__name__}") from None

    def validate(self, token: str | None) -> dict[str, Any]:
        if not token or not isinstance(token, str):
            raise LogoutTokenError("logout_token 누락")
        if token.count(".") != 2:
            raise LogoutTokenError("JWS 형식이 아님")

        claims = dict(self._decode(token).claims)
        now = self._clock()

        if claims.get("iss") != self.issuer:
            raise LogoutTokenError("iss 불일치")

        aud = claims.get("aud")
        auds = [aud] if isinstance(aud, str) else (aud if isinstance(aud, list) else [])
        if self.client_id not in auds:
            raise LogoutTokenError("aud 불일치")

        iat = claims.get("iat")
        if not isinstance(iat, (int, float)) or isinstance(iat, bool):
            raise LogoutTokenError("iat 누락")
        if iat > now + self.leeway or iat < now - self.max_age - self.leeway:
            raise LogoutTokenError("iat 허용 범위 밖")

        if "exp" in claims:
            exp = claims["exp"]
            if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp < now - self.leeway:
                raise LogoutTokenError("만료된 토큰")

        jti = claims.get("jti")
        if not isinstance(jti, str) or not jti:
            raise LogoutTokenError("jti 누락")

        events = claims.get("events")
        if not isinstance(events, dict) or not isinstance(events.get(BACKCHANNEL_LOGOUT_EVENT), dict):
            raise LogoutTokenError("backchannel-logout events claim 누락")

        if "nonce" in claims:
            raise LogoutTokenError("nonce가 포함된 토큰은 거부")

        sid = claims.get("sid")
        if not isinstance(sid, str) or not sid:
            # Keycloak 클라이언트를 backchannel.logout.session.required=true로 구성하므로 sid는 필수
            raise LogoutTokenError("sid 누락")
        sub = claims.get("sub")
        if sub is not None and (not isinstance(sub, str) or not sub):
            raise LogoutTokenError("sub 형식 오류")

        # 모든 검증을 통과한 뒤에만 jti를 기록한다. 재사용(replay)은 거부한다.
        with self._lock:
            expire_before = now - self.max_age - 2 * self.leeway
            for old_jti, seen_at in list(self._seen_jti.items()):
                if seen_at < expire_before:
                    del self._seen_jti[old_jti]
            if jti in self._seen_jti:
                raise LogoutTokenError("이미 사용된 jti")
            self._seen_jti[jti] = now

        return claims
