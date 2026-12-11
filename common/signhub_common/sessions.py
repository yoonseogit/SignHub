"""서버 측 인메모리 앱 세션 저장소.

Flask 서명 쿠키에는 임의의 앱 세션 ID만 들어가고, 사용자 신원·Keycloak sid·
ID token·만료 시각은 이 저장소에 둔다. 단일 프로세스 로컬 실습용이다.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field


@dataclass
class AuthSession:
    session_id: str
    sub: str
    username: str
    sid: str
    id_token: str
    csrf_token: str
    expires_at: float
    created_at: float = field(default_factory=time.time)

    def is_expired(self, now: float | None = None) -> bool:
        return (now if now is not None else time.time()) >= self.expires_at


class SessionStore:
    def __init__(self, clock=time.time):
        self._lock = threading.Lock()
        self._sessions: dict[str, AuthSession] = {}
        self._by_sid: dict[str, set[str]] = {}
        self._clock = clock

    def create(self, *, sub: str, username: str, sid: str, id_token: str, expires_at: float) -> AuthSession:
        session = AuthSession(
            session_id=secrets.token_urlsafe(32),
            sub=sub,
            username=username,
            sid=sid,
            id_token=id_token,
            csrf_token=secrets.token_urlsafe(32),
            expires_at=expires_at,
            created_at=self._clock(),
        )
        with self._lock:
            self._sessions[session.session_id] = session
            self._by_sid.setdefault(sid, set()).add(session.session_id)
        return session

    def get(self, session_id: str | None) -> AuthSession | None:
        """유효한 세션만 반환한다. 만료된 세션은 제거한다."""
        if not session_id:
            return None
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return None
            if session.is_expired(self._clock()):
                self._remove_locked(session_id)
                return None
            return session

    def delete(self, session_id: str | None) -> bool:
        if not session_id:
            return False
        with self._lock:
            return self._remove_locked(session_id)

    def delete_by_sid(self, sid: str, sub: str | None = None) -> int:
        """Keycloak sid에 연결된 세션을 모두 제거하고 제거한 개수를 반환한다."""
        with self._lock:
            ids = list(self._by_sid.get(sid, ()))
            removed = 0
            for session_id in ids:
                session = self._sessions.get(session_id)
                if session is not None and sub is not None and session.sub != sub:
                    continue
                if self._remove_locked(session_id):
                    removed += 1
            return removed

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def _remove_locked(self, session_id: str) -> bool:
        session = self._sessions.pop(session_id, None)
        if session is None:
            return False
        ids = self._by_sid.get(session.sid)
        if ids is not None:
            ids.discard(session_id)
            if not ids:
                del self._by_sid[session.sid]
        return True
