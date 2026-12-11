"""OIDC 로그인, 세션, CSRF, 쿠키 분리, Back-Channel Logout 단위 테스트.

테스트용 IdP 키와 모의 토큰 응답을 사용한다. 실제 Keycloak 연동 검증을 대체하지 않는다.
"""

from __future__ import annotations

import io
import time
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import (
    INTERNAL_BASE,
    ISSUER,
    PUBLIC_BASE,
    csrf_of,
    login,
    raw_discovery,
    start_login,
)
from signhub_common.oidc import DiscoveryError, build_metadata


def store_of(app):
    return app.extensions["signhub_auth"].store


# --- discovery 주소 분리 ----------------------------------------------------

def test_metadata_rewrites_only_server_side_endpoints():
    md = build_metadata(raw_discovery(), issuer=ISSUER, public_base=PUBLIC_BASE, internal_base=INTERNAL_BASE)
    assert md["issuer"] == ISSUER
    assert md["authorization_endpoint"].startswith(PUBLIC_BASE)
    assert md["end_session_endpoint"].startswith(PUBLIC_BASE)
    assert md["token_endpoint"].startswith(INTERNAL_BASE)
    assert md["jwks_uri"].startswith(INTERNAL_BASE)
    assert md["userinfo_endpoint"].startswith(INTERNAL_BASE)
    assert md["id_token_signing_alg_values_supported"] == ["RS256"]


def test_metadata_rejects_issuer_mismatch():
    raw = raw_discovery()
    raw["issuer"] = "http://keycloak:8080/realms/signhub"
    with pytest.raises(DiscoveryError):
        build_metadata(raw, issuer=ISSUER, public_base=PUBLIC_BASE, internal_base=INTERNAL_BASE)


# --- 로그인 -----------------------------------------------------------------

def test_t01_unauthenticated_root_redirects_to_login(app_a):
    resp = app_a.test_client().get("/")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/login")


def test_login_redirects_to_keycloak_with_pkce(app_a):
    location, params = start_login(app_a.test_client())
    assert location.startswith(f"{ISSUER}/protocol/openid-connect/auth")
    assert params["client_id"] == "sign-service"
    assert params["redirect_uri"] == "http://localhost:5001/callback"
    assert params["response_type"] == "code"
    assert set(params["scope"].split()) == {"openid", "profile"}
    assert params["code_challenge_method"] == "S256"
    assert params["code_challenge"] and params["state"] and params["nonce"]


def test_t02_login_creates_session_and_shows_username(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    resp = login(app_a, client, tokens, monkeypatch)
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/")
    page = client.get("/")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "student" in html and "인증 완료" in html
    assert store_of(app_a).count() == 1


def test_tokens_not_in_cookie_or_html(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    login(app_a, client, tokens, monkeypatch)
    auth_session = next(iter(store_of(app_a)._sessions.values()))
    cookie = client.get_cookie("signhub_a_session")
    assert cookie is not None
    assert auth_session.id_token not in cookie.value
    assert auth_session.id_token not in client.get("/").get_data(as_text=True)


def test_cookie_flags(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    resp = login(app_a, client, tokens, monkeypatch)
    set_cookie = resp.headers["Set-Cookie"]
    assert set_cookie.startswith("signhub_a_session=")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
    assert "Domain=" not in set_cookie


@pytest.mark.parametrize(
    "overrides",
    [
        {"nonce": "wrong-nonce"},
        {"aud": "verify-service", "azp": "verify-service"},
        {"iss": "http://keycloak:8080/realms/signhub"},
        {"exp": int(time.time()) - 3600, "iat": int(time.time()) - 4000},
        {"sid": None},
    ],
    ids=["nonce", "aud", "iss", "expired", "no-sid"],
)
def test_callback_rejects_invalid_id_token(app_a, tokens, monkeypatch, overrides):
    client = app_a.test_client()
    resp = login(app_a, client, tokens, monkeypatch, id_token_overrides=overrides)
    assert resp.status_code == 400
    assert store_of(app_a).count() == 0
    assert client.get("/").status_code == 302


def test_callback_rejects_forged_signature(app_a, tokens, attacker_key, monkeypatch):
    client = app_a.test_client()
    auth = app_a.extensions["signhub_auth"]
    _, params = start_login(client)
    forged = tokens.sign(
        {"iss": ISSUER, "aud": "sign-service", "sub": "x", "sid": "s", "nonce": params["nonce"],
         "iat": int(time.time()), "exp": int(time.time()) + 300},
        key=attacker_key,
    )
    monkeypatch.setattr(auth.client, "fetch_access_token", lambda **kw: {"access_token": "a", "token_type": "Bearer", "id_token": forged})
    resp = client.get(f"/callback?code=c&state={params['state']}")
    assert resp.status_code == 400
    assert store_of(app_a).count() == 0


def test_callback_rejects_state_mismatch(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    start_login(client)
    resp = client.get("/callback?code=c&state=attacker-state")
    assert resp.status_code == 400
    assert store_of(app_a).count() == 0


def test_callback_error_param(app_a):
    resp = app_a.test_client().get("/callback?error=access_denied")
    assert resp.status_code == 400


def test_session_id_rotates_on_relogin(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    login(app_a, client, tokens, monkeypatch)
    with client.session_transaction() as s:
        first = s["app_session_id"]
    # 로그인 상태에서는 /login이 바로 / 로 보내므로, 세션 만료 후 재로그인으로 확인한다.
    store_of(app_a).get(first).expires_at = time.time() - 1
    login(app_a, client, tokens, monkeypatch)
    with client.session_transaction() as s:
        second = s["app_session_id"]
    assert first != second
    assert store_of(app_a).get(first) is None
    assert store_of(app_a).count() == 1


def test_session_expiry(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    login(app_a, client, tokens, monkeypatch)
    auth_session = next(iter(store_of(app_a)._sessions.values()))
    assert auth_session.expires_at <= time.time() + 300 + 1
    auth_session.expires_at = time.time() - 1
    resp = client.get("/")
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/login")
    assert store_of(app_a).count() == 0


def test_session_lifetime_capped_by_id_token_exp(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    exp = int(time.time()) + 60
    login(app_a, client, tokens, monkeypatch, id_token_overrides={"exp": exp})
    auth_session = next(iter(store_of(app_a)._sessions.values()))
    assert auth_session.expires_at == exp


# --- 401 / CSRF -------------------------------------------------------------

def test_t07_unauthenticated_post_sign_verify_401(app_a, app_b):
    a = app_a.test_client().post("/sign", data={"document": (io.BytesIO(b"x"), "d.txt")}, content_type="multipart/form-data")
    b = app_b.test_client().post(
        "/verify",
        data={"document": (io.BytesIO(b"x"), "d.txt"), "signature": (io.BytesIO(b"\0" * 256), "s.sig")},
        content_type="multipart/form-data",
    )
    assert a.status_code == 401
    assert b.status_code == 401


def test_unauthenticated_logout_401(app_a):
    assert app_a.test_client().post("/logout").status_code == 401


@pytest.mark.parametrize("csrf", [None, "", "wrong-token"])
def test_csrf_rejected_on_sign(app_a, tokens, monkeypatch, csrf):
    client = app_a.test_client()
    login(app_a, client, tokens, monkeypatch)
    data = {"document": (io.BytesIO(b"x"), "d.txt")}
    if csrf is not None:
        data["csrf_token"] = csrf
    assert client.post("/sign", data=data, content_type="multipart/form-data").status_code == 403


def test_csrf_rejected_on_verify_and_logout(app_b, tokens, monkeypatch):
    client = app_b.test_client()
    login(app_b, client, tokens, monkeypatch)
    resp = client.post(
        "/verify",
        data={"csrf_token": "bad", "document": (io.BytesIO(b"x"), "d"), "signature": (io.BytesIO(b"\0" * 256), "s")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 403
    assert client.post("/logout", data={"csrf_token": "bad"}).status_code == 403
    assert store_of(app_b).count() == 1  # CSRF 실패 시 세션 유지


# --- 쿠키 분리 --------------------------------------------------------------

def test_cookie_names_and_isolation(app_a, app_b, tokens, monkeypatch):
    assert app_a.config["SESSION_COOKIE_NAME"] != app_b.config["SESSION_COOKIE_NAME"]
    assert app_a.config["SECRET_KEY"] != app_b.config["SECRET_KEY"]

    client_a = app_a.test_client()
    login(app_a, client_a, tokens, monkeypatch)
    a_cookie = client_a.get_cookie("signhub_a_session").value

    # 같은 브라우저(localhost)에는 A 쿠키가 B 요청에도 실리지만 B는 무시한다.
    client_b = app_b.test_client()
    client_b.set_cookie("signhub_a_session", a_cookie, domain="localhost")
    assert client_b.get("/").status_code == 302

    # A 쿠키 값을 B 쿠키 이름으로 넣어도 서명 키가 달라 인증되지 않는다.
    client_b.set_cookie("signhub_b_session", a_cookie, domain="localhost")
    assert client_b.get("/").status_code == 302


# --- RP-Initiated Logout ----------------------------------------------------

def test_logout_redirects_to_keycloak_end_session(app_a, tokens, monkeypatch):
    client = app_a.test_client()
    login(app_a, client, tokens, monkeypatch)
    id_token = next(iter(store_of(app_a)._sessions.values())).id_token
    resp = client.post("/logout", data={"csrf_token": csrf_of(app_a, client)})
    assert resp.status_code == 302
    url = urlparse(resp.headers["Location"])
    params = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert f"{url.scheme}://{url.netloc}{url.path}" == f"{ISSUER}/protocol/openid-connect/logout"
    assert params["id_token_hint"] == id_token
    assert params["post_logout_redirect_uri"] == "http://localhost:5001/logged-out"
    assert params["state"]
    assert store_of(app_a).count() == 0
    assert client.get("/").status_code == 302

    page = client.get(f"/logged-out?state={params['state']}")
    assert page.status_code == 200
    assert "로그아웃되었습니다" in page.get_data(as_text=True)


def test_logged_out_is_public(app_b):
    resp = app_b.test_client().get("/logged-out")
    assert resp.status_code == 200
    assert "다시 로그인" in resp.get_data(as_text=True)


# --- Back-Channel Logout ----------------------------------------------------

def post_logout_token(client, token):
    return client.post("/backchannel-logout", data={"logout_token": token})


def test_backchannel_valid_token_removes_sid_sessions(app_b, tokens, monkeypatch):
    c1, c2, other = app_b.test_client(), app_b.test_client(), app_b.test_client()
    login(app_b, c1, tokens, monkeypatch, sid="sid-X")
    login(app_b, c2, tokens, monkeypatch, sid="sid-X")
    login(app_b, other, tokens, monkeypatch, sid="sid-Y", sub="user-456")
    assert store_of(app_b).count() == 3

    resp = post_logout_token(app_b.test_client(), tokens.logout_token(client_id="verify-service", sid="sid-X"))
    assert resp.status_code == 200
    assert store_of(app_b).count() == 1
    # 쿠키가 남아 있어도 서버 측 세션은 무효
    assert c1.get("/").status_code == 302
    assert c2.get("/").status_code == 302
    assert other.get("/").status_code == 200


def test_backchannel_repeat_and_replay(app_b, tokens, monkeypatch):
    client = app_b.test_client()
    login(app_b, client, tokens, monkeypatch, sid="sid-R")
    token = tokens.logout_token(client_id="verify-service", sid="sid-R")
    assert post_logout_token(client, token).status_code == 200
    # 같은 jti 재전송(replay)은 거부
    assert post_logout_token(client, token).status_code == 400
    # 이미 제거된 sid에 대한 새 logout_token은 멱등 처리
    assert post_logout_token(client, tokens.logout_token(client_id="verify-service", sid="sid-R")).status_code == 200


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "sign-service"},
        {"iss": "http://evil.example/realms/signhub"},
        {"events": None},
        {"events": {"http://example.com/other-event": {}}},
        {"nonce": "n"},
        {"sid": None},
        {"jti": None},
        {"iat": None},
        {"iat": int(time.time()) - 3600},
        {"iat": int(time.time()) + 3600},
        {"exp": int(time.time()) - 3600},
    ],
    ids=["aud", "iss", "no-events", "wrong-event", "nonce", "no-sid", "no-jti", "no-iat", "old-iat", "future-iat", "expired"],
)
def test_backchannel_rejects_invalid_claims(app_b, tokens, monkeypatch, overrides):
    client = app_b.test_client()
    login(app_b, client, tokens, monkeypatch, sid="kc-sid-1")
    claims = {"sid": "kc-sid-1"}
    claims.update(overrides)
    token = tokens.logout_token(client_id="verify-service", **claims)
    assert post_logout_token(app_b.test_client(), token).status_code == 400
    assert store_of(app_b).count() == 1
    assert client.get("/").status_code == 200


def test_backchannel_rejects_forged_signature(app_b, tokens, attacker_key, monkeypatch):
    client = app_b.test_client()
    login(app_b, client, tokens, monkeypatch, sid="kc-sid-1")
    forged = tokens.logout_token(client_id="verify-service", sid="kc-sid-1", key=attacker_key)
    assert post_logout_token(app_b.test_client(), forged).status_code == 400
    assert store_of(app_b).count() == 1


@pytest.mark.parametrize("value", [None, "", "not-a-jwt", "a.b.c"])
def test_backchannel_rejects_garbage(app_b, value):
    data = {} if value is None else {"logout_token": value}
    assert app_b.test_client().post("/backchannel-logout", data=data).status_code == 400


def test_backchannel_rejects_alg_none(app_b, tokens, monkeypatch):
    import base64
    import json

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    claims = {"iss": ISSUER, "aud": "verify-service", "sid": "kc-sid-1", "iat": int(time.time()),
              "jti": "j", "events": {"http://schemas.openid.net/event/backchannel-logout": {}}}
    token = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(claims)}."
    client = app_b.test_client()
    login(app_b, client, tokens, monkeypatch, sid="kc-sid-1")
    assert post_logout_token(app_b.test_client(), token).status_code == 400
    assert store_of(app_b).count() == 1


# --- 오류 응답 --------------------------------------------------------------

def test_error_pages_do_not_leak_trace(app_a):
    resp = app_a.test_client().get("/does-not-exist")
    assert resp.status_code == 404
    assert "Traceback" not in resp.get_data(as_text=True)


def test_security_headers(app_a):
    resp = app_a.test_client().get("/logged-out")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
