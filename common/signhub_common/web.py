"""두 서비스가 공유하는 Flask 앱 구성, OIDC 로그인/로그아웃, 세션·CSRF 처리."""

from __future__ import annotations

import functools
import hmac
import io
import logging
import time
from pathlib import Path
from typing import Any, Callable

import requests
from authlib.integrations.flask_client import OAuth
from flask import Flask, Request, abort, g, redirect, render_template, request, session, url_for
from jinja2 import ChoiceLoader, FileSystemLoader
from werkzeug.exceptions import HTTPException
from werkzeug.serving import WSGIRequestHandler

from .config import ServiceConfig
from .crypto import MAX_REQUEST_SIZE
from .oidc import JwksProvider, LogoutTokenError, LogoutTokenValidator, discover, http_jwks_fetcher
from .sessions import AuthSession, SessionStore

log = logging.getLogger("signhub")

SESSION_KEY = "app_session_id"
COMMON_TEMPLATES = Path(__file__).resolve().parent / "templates"

SERVICE_INFO = {
    "a": {"label": "서비스 A", "title": "문서 전자서명", "other_label": "서명 검증 서비스로 이동 →"},
    "b": {"label": "서비스 B", "title": "전자서명 검증", "other_label": "← 전자서명 서비스로 이동"},
}

ERROR_MESSAGES = {
    400: ("잘못된 요청", "요청 내용을 확인한 뒤 다시 시도하세요."),
    401: ("로그인이 필요합니다", "인증되지 않은 요청입니다. 로그인한 뒤 다시 시도하세요."),
    403: ("요청이 거부되었습니다", "보안 토큰(CSRF)이 유효하지 않습니다. 페이지를 새로고침한 뒤 다시 시도하세요."),
    404: ("페이지를 찾을 수 없습니다", "요청한 주소가 존재하지 않습니다."),
    405: ("허용되지 않는 요청 방식", "이 주소는 해당 요청 방식을 지원하지 않습니다."),
    413: ("파일이 너무 큽니다", "문서는 최대 10MB까지 업로드할 수 있습니다."),
    500: ("서버 오류", "요청을 처리하는 중 오류가 발생했습니다. 잠시 후 다시 시도하세요."),
}


class InMemoryRequest(Request):
    """업로드 파일을 임시 파일로 스풀링하지 않고 메모리(BytesIO)에서만 처리한다.

    전체 요청 크기는 MAX_CONTENT_LENGTH(11 MiB)로 제한되므로 메모리 사용량도 제한된다.
    """

    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return io.BytesIO()


class SafeRequestHandler(WSGIRequestHandler):
    """접근 로그에서 쿼리 문자열(authorization code, state 등)을 제거한다."""

    def log_request(self, code="-", size="-") -> None:
        path = getattr(self, "path", "").split("?", 1)[0]
        self.log("info", '"%s %s" %s', getattr(self, "command", "-"), path, code)


class Auth:
    def __init__(self, app: Flask, config: ServiceConfig, metadata: dict[str, Any], jwks: JwksProvider):
        self.config = config
        self.store = SessionStore()
        self.oauth = OAuth(app)
        # server_metadata_url 대신 미리 검증/주소 분리한 metadata를 직접 전달한다.
        self.client = self.oauth.register(
            "keycloak",
            client_id=config.client_id,
            client_secret=config.client_secret,
            client_kwargs={"scope": "openid profile", "code_challenge_method": "S256"},
            **metadata,
        )
        self.logout_validator = LogoutTokenValidator(
            issuer=config.issuer, client_id=config.client_id, jwks=jwks, max_age=300, leeway=60
        )

    # --- 세션 조회 ---------------------------------------------------------
    def current(self) -> AuthSession | None:
        if "auth_session" not in g:
            session_id = session.get(SESSION_KEY)
            auth_session = self.store.get(session_id)
            if session_id and auth_session is None:
                session.pop(SESSION_KEY, None)  # 만료되었거나 무효화된 세션
            g.auth_session = auth_session
        return g.auth_session

    def verify_csrf(self, auth_session: AuthSession) -> None:
        sent = request.form.get("csrf_token", "")
        if not sent or not hmac.compare_digest(sent, auth_session.csrf_token):
            abort(403)

    def page_login_required(self, view: Callable) -> Callable:
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            if self.current() is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapper

    def api_login_required(self, view: Callable) -> Callable:
        """인증되지 않은 기능 호출은 401, CSRF 실패는 403."""

        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            auth_session = self.current()
            if auth_session is None:
                abort(401)
            self.verify_csrf(auth_session)
            return view(*args, **kwargs)

        return wrapper

    # --- 라우트 -----------------------------------------------------------
    def register_routes(self, app: Flask) -> None:
        cfg = self.config

        @app.get("/login")
        def login():
            if self.current() is not None:
                return redirect(url_for("index"))
            return self.client.authorize_redirect(redirect_uri=cfg.redirect_uri)

        @app.get("/callback")
        def callback():
            if request.args.get("error"):
                log.warning("OIDC 인증 오류 응답 수신: %s", request.args.get("error"))
                return message_page("로그인 실패", "인증이 취소되었거나 실패했습니다.", 400, login_link=True)
            try:
                token = self.client.authorize_access_token(
                    claims_options={
                        "iss": {"essential": True, "values": [cfg.issuer]},
                        "aud": {"essential": True, "values": [cfg.client_id]},
                    }
                )
            except Exception as exc:  # state 불일치, 토큰 교환 실패, ID token 검증 실패 모두 인증 실패
                log.warning("OIDC 콜백 검증 실패: %s", type(exc).__name__)
                return message_page("로그인 실패", "인증 응답을 검증하지 못했습니다. 다시 로그인하세요.", 400, login_link=True)

            userinfo = token.get("userinfo")
            if not userinfo:
                log.warning("OIDC 콜백: ID token 없음")
                return message_page("로그인 실패", "ID token이 없습니다.", 400, login_link=True)
            sub, sid = userinfo.get("sub"), userinfo.get("sid")
            username = userinfo.get("preferred_username") or sub
            exp = userinfo.get("exp")
            if not sub or not sid or not isinstance(exp, (int, float)):
                log.warning("OIDC 콜백: 필수 클레임(sub/sid/exp) 누락")
                return message_page("로그인 실패", "ID token에 필요한 정보가 없습니다.", 400, login_link=True)

            # 세션 고정 방지: 로그인 성공 시 기존 세션을 버리고 새 앱 세션 ID를 발급한다.
            self.store.delete(session.get(SESSION_KEY))
            session.clear()
            expires_at = min(time.time() + cfg.session_lifetime, float(exp))
            auth_session = self.store.create(
                sub=sub, username=username, sid=sid, id_token=token["id_token"], expires_at=expires_at
            )
            session[SESSION_KEY] = auth_session.session_id
            log.info("로그인 성공: user=%s", username)
            return redirect(url_for("index"))

        @app.post("/logout")
        def logout():
            auth_session = self.current()
            if auth_session is None:
                abort(401)
            self.verify_csrf(auth_session)
            self.store.delete(auth_session.session_id)
            session.clear()
            log.info("로그아웃 요청: user=%s", auth_session.username)
            # RP-Initiated Logout: Keycloak SSO 세션 종료 → backchannel로 다른 서비스 세션도 종료
            return self.client.logout_redirect(
                post_logout_redirect_uri=cfg.post_logout_redirect_uri,
                id_token_hint=auth_session.id_token,
            )

        @app.get("/logged-out")
        def logged_out():
            if request.args.get("state"):
                try:
                    self.client.validate_logout_response()
                except Exception as exc:
                    log.info("로그아웃 state 확인 실패: %s", type(exc).__name__)
            return render_template("logged_out.html", still_logged_in=self.current() is not None)

        @app.post("/backchannel-logout")
        def backchannel_logout():
            # 브라우저 쿠키/CSRF 대신 서명된 logout_token 검증으로 보호한다.
            try:
                claims = self.logout_validator.validate(request.form.get("logout_token"))
            except LogoutTokenError as exc:
                log.warning("backchannel logout 거부: %s", exc)
                return {"error": "invalid_request"}, 400, {"Cache-Control": "no-store"}
            except requests.RequestException as exc:
                log.warning("backchannel logout: JWKS 조회 실패 (%s)", type(exc).__name__)
                return {"error": "invalid_request"}, 400, {"Cache-Control": "no-store"}
            removed = self.store.delete_by_sid(claims["sid"], claims.get("sub"))
            log.info("backchannel logout 처리: 세션 %d개 제거", removed)
            return "", 200, {"Cache-Control": "no-store"}


def message_page(title: str, message: str, status: int, *, login_link: bool = False):
    return render_template("message.html", title=title, message=message, login_link=login_link), status


def create_service_app(
    import_name: str,
    config: ServiceConfig,
    *,
    root_path: str | None = None,
    metadata: dict[str, Any] | None = None,
    jwks: JwksProvider | None = None,
) -> tuple[Flask, Auth]:
    app = Flask(import_name, root_path=root_path)
    app.request_class = InMemoryRequest
    app.jinja_loader = ChoiceLoader([app.jinja_loader, FileSystemLoader(str(COMMON_TEMPLATES))])
    app.config.update(
        SECRET_KEY=config.secret_key,
        SESSION_COOKIE_NAME=config.session_cookie_name,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,  # 로컬 HTTP 실습용. 운영 환경은 HTTPS + Secure 필수
        SESSION_COOKIE_DOMAIN=None,
        MAX_CONTENT_LENGTH=MAX_REQUEST_SIZE,
        PROPAGATE_EXCEPTIONS=False,
    )

    if metadata is None:
        metadata = discover(issuer=config.issuer, public_base=config.public_base, internal_base=config.internal_base)
    if jwks is None:
        jwks = JwksProvider(http_jwks_fetcher(metadata["jwks_uri"]))

    auth = Auth(app, config, metadata, jwks)
    auth.register_routes(app)
    app.extensions["signhub_auth"] = auth
    info = SERVICE_INFO[config.service_id]

    @app.context_processor
    def inject_common():
        auth_session = auth.current()
        return {
            "auth": auth_session,
            "csrf_token": auth_session.csrf_token if auth_session else "",
            "service": info,
            "other_service_url": config.other_service_url,
        }

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException):
        code = exc.code or 500
        title, message = ERROR_MESSAGES.get(code, (f"오류 {code}", "요청을 처리할 수 없습니다."))
        return message_page(title, message, code, login_link=code == 401)

    @app.errorhandler(Exception)
    def unhandled_error(exc: Exception):
        log.error("처리되지 않은 오류: %s", type(exc).__name__)
        title, message = ERROR_MESSAGES[500]
        return message_page(title, message, 500)

    return app, auth


def run_app(app: Flask, port: int) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # 단일 프로세스, debug/reloader 비활성화
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False, threaded=True, request_handler=SafeRequestHandler)
