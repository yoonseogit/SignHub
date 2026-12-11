# SignHub 테스트 결과

실제로 실행한 항목만 PASS/FAIL로 적었습니다. 실행하지 않았거나 다른 방법으로 대체한 항목은 그렇게 표시했습니다.

## 실행 환경

| 항목 | 값 |
|---|---|
| 실행 날짜 | 2026-12-11 (UTC 06:36~06:40) |
| 호스트 | macOS 26.6.2 (Apple Silicon) |
| Docker | Engine 29.9.3 (linux-arm64), Compose v5.7.1 |
| Keycloak 이미지 | `quay.io/keycloak/keycloak:26.8.2` (start-dev) |
| 앱 베이스 이미지 | `python:3.12.16-slim` |
| Python 패키지 | Flask 3.1.3, Werkzeug 3.1.9, Authlib 1.9.11, joserfc 1.8.0, cryptography 51.0.1, requests 2.34.2 |
| 테스트 도구 | pytest 9.2.0 (호스트 Python 3.12 venv) |
| 브라우저 | Claude 데스크톱 앱 내장 브라우저 (Chromium 계열), Google Chrome 시크릿 창(T06) |

## 1. 자동 테스트 (pytest)

```text
$ .venv/bin/python -m pytest -q
72 passed
```

| 분류 | 확인 내용 | 결과 |
|---|---|---|
| 키 생성 | PKCS#8/SPKI 형식, e=65537, 2048비트, 개인키 0600, 덮어쓰기 안 함, 한쪽만 있으면 오류, 키 쌍 불일치 오류 | PASS |
| 서명/검증 | 256바이트, PSS 무작위성, MGF1-SHA256·salt 32 파라미터, 빈 파일, 문서 변조 실패, 서명 변조 실패, 다른 공개키 실패 | PASS |
| 엔드포인트 | T08~T11, 파일 누락 400, 서명 길이 0/255/257/512 → 400, 문서 10MiB 허용, 10MiB+1 → 413, 요청 11MiB 초과 → 413, 파일 내용 HTML 미반영 | PASS |
| discovery | 서버 측 endpoint만 내부 주소로 변경, issuer 불일치 거부, RS256만 허용 | PASS |
| 로그인 | PKCE S256·state·nonce·scope, 세션 생성, 토큰이 쿠키/HTML에 없음, 쿠키 속성(HttpOnly, SameSite=Lax, Domain 없음) | PASS |
| ID token 거부 | nonce/aud/iss 불일치, 만료, sid 없음, 위조 서명, state 불일치, error 응답 | PASS |
| 세션 | 재로그인 시 세션 ID 교체, 만료 시 제거·재인증, 수명이 ID token exp를 넘지 않음 | PASS |
| 401/CSRF | 비인증 `/sign`·`/verify`·`/logout` → 401, CSRF 누락/빈 값/불일치 → 403, 실패 시 세션 유지 | PASS |
| 쿠키 분리 | 이름·SECRET_KEY 상이, A 쿠키로 B 인증 불가 | PASS |
| RP-Initiated Logout | end-session URL, `id_token_hint`, `post_logout_redirect_uri`, `state`, 로컬 세션 삭제 | PASS |
| Back-Channel Logout | 유효 토큰 → 같은 sid 세션만 삭제, jti 재사용 거부, 이미 삭제된 sid 멱등 200, aud/iss/events/nonce/sid/jti/iat/exp 오류 거부, 위조 서명·`alg=none`·형식 오류 거부(세션 유지) | PASS |

인증 단위 테스트는 테스트용 RSA 키와 모의 토큰 응답을 사용하며, 아래 실제 Keycloak 검증을 대체하지 않습니다.

## 2. 실제 컨테이너 환경 검증

`docker compose up -d --build` 후 내장 브라우저와 HTTP 클라이언트로 검증했습니다.

### 사전 확인

| 확인 | 관찰 결과 | 결과 |
|---|---|---|
| 컨테이너 3개 실행 | keycloak (healthy), service-a, service-b 실행 | PASS |
| realm import | 로그 `Realm 'signhub' imported` | PASS |
| `${ENV}` 치환 | 관리 API로 두 클라이언트 secret이 `.env` 값과 일치함을 확인 (값은 출력하지 않음) | PASS |
| 클라이언트 설정 | PKCE S256, backchannel URL, Implicit/Direct Access/Service Accounts 비활성 | PASS |
| realm 설정 | 등록 비활성, 기본 로케일 ko, student 필수 동작 없음 | PASS |
| issuer | 외부·내부 discovery 모두 issuer = `http://localhost:8080/realms/signhub`, token endpoint는 내부 주소로 호출 | PASS |
| 키 마운트 | B 컨테이너에 개인키 없음, 공개키만 읽기 전용 | PASS |
| 이미지 | 두 앱 이미지에 SignHub 키·`.env` 없음 (시스템 CA 인증서만 존재), 비root(UID 10001) 실행 | PASS |
| Git 제외 | `git check-ignore`: `.env`, `keys/private_key.pem`, `keys/public_key.pem` 제외 확인 | PASS |
| 로그 | 접근 로그에 쿼리 문자열(code, state) 없음 | PASS |

### 테스트 명세 T01~T11

| ID | 절차 | 관찰 결과 | 결과 | 증거 |
|---|---|---|---|---|
| T01 | 내장 브라우저(이전 쿠키 없음)에서 A 접속 | Keycloak "계정에 로그인" 한국어 화면, URL에 `code_challenge_method=S256` | PASS | `02-login.jpg` (로그아웃 후 다시 캡처한 같은 화면) |
| T02 | student로 로그인 | A 화면, "로그인 사용자: student ✓ 인증 완료" | PASS | `03-sign-authenticated.jpg` |
| T03 | 같은 브라우저에서 "서명 검증 서비스로 이동" 클릭 | ID/PW 입력 없이 B 화면. B 로그: `/` → `/login` → `/callback` → `/` (약 50ms) | PASS | `04-verify-sso.jpg` |
| T04 | A·B 모두 로그인 상태에서 A 로그아웃 후 A 재접근 | `/logged-out` 완료 화면 → A 접속 시 Keycloak 로그인 화면 | PASS | `05-logout.jpg` |
| T05 | 같은 로그아웃 직후, 재로그인 없이 B 재접근 | B 로그 `backchannel logout 처리: 세션 1개 제거` → B 접속 시 Keycloak 로그인 화면 | PASS | `06-relogin.jpg` |
| T05-역방향 | B 로그인 → A(SSO) → **B에서** 로그아웃 → A의 이전 쿠키와 이전 CSRF 토큰으로 `/sign` POST | A 로그 `세션 1개 제거`, `/sign` 응답 **401** | PASS | 서버 로그 |
| T06 | 새 브라우저 세션에서 B 접근 | Google Chrome **시크릿 창**으로 http://localhost:5002 접속 → Keycloak 로그인 화면(`client_id=verify-service`). 쿠키 없는 HTTP 클라이언트로도 A·B 모두 로그인 폼으로 이동 확인 | PASS | `07-new-session.jpg` |
| T07 | 쿠키 없이 `/sign`, `/verify` POST | 각각 401 | PASS | — |
| T08 | A에서 문서 서명 | 200, `application/octet-stream`, `attachment; filename="signature.sig"`, 256바이트. 사용자가 일반 Chrome에서 직접 파일을 골라 서명 → 다운로드 목록에 `signature.sig 256B · 완료`, Finder 정보 256바이트 | PASS | `08-sign-download.png`, `08-sign-download-size.png`, `08-sign-request.jpg` |
| T09 | B에 원본 문서 + 서명 제출 | "✓ 검증 성공 — 서비스의 공개키와 문서의 전자서명이 일치합니다." | PASS | `09-valid.jpg` |
| T10 | 문서 첫 바이트 변조 + 원래 서명 | "✕ 검증 실패 — 문서 또는 서명이 변경되었거나 일치하지 않습니다." (HTTP 200) | PASS | `10-invalid.jpg` |
| T11 | 서명 101번째 바이트 변조 + 원본 문서 | "✕ 검증 실패" (HTTP 200) | PASS | `11-invalid-signature.jpg` |

**파일 업로드 방식 참고 (T08~T11)**: 내장 브라우저에서는 OS 파일 선택 대화상자를 쓸 수 없어, 로그인된 실제 브라우저 페이지 안에서 JavaScript로 파일 객체를 만들었습니다.
- T08: 같은 세션 쿠키와 페이지의 CSRF 토큰으로 `/sign`에 multipart POST를 보냈습니다.
- T09~T11: B의 실제 `<form>`의 파일 입력에 파일을 넣고 폼을 제출했습니다.

- T08은 이후 A의 실제 `<form>`에 `sample.txt`를 넣고 제출하는 것도 확인했습니다(`08-sign-request.jpg`, 서버 200).

서버 쪽 처리 경로는 사용자가 직접 파일을 고를 때와 같습니다. 실제 다운로드는 사용자가 일반 Chrome에서 직접 확인했습니다(`08-sign-download.png`: 다운로드 목록 `signature.sig 256B · 완료`, `08-sign-download-size.png`: Finder 정보 256바이트).

### 추가 실제 환경 검사

| 검사 | 결과 |
|---|---|
| 위조 logout_token(임의 JWS) → A·B 모두 400, 로그 `서명 검증 실패` | PASS |
| logout_token 누락 → A·B 모두 400 | PASS |
| Keycloak이 보낸 실제 logout_token이 검증을 통과하고 sid로 세션 삭제 | PASS (로그로 확인) |
| 실제 Keycloak ID token에 `sid` 포함 (없으면 로그인 실패하도록 구현됨) | PASS |

## 3. 화면 캡처

`docs/screenshots/`에 있는 파일은 실제 실행 화면입니다(800×600, 내장 브라우저). 비밀번호·secret·토큰은 화면에 나오지 않습니다.

| 파일 | 내용 | 상태 |
|---|---|---|
| `01-keycloak-clients.jpg` | 관리 콘솔 signhub 클라이언트 목록 (sign-service, verify-service) | 있음 |
| `02-login.jpg` | A 접속 시 Keycloak 로그인 화면 | 있음 |
| `03-sign-authenticated.jpg` | 서비스 A 인증 완료 | 있음 |
| `04-verify-sso.jpg` | SSO로 들어간 서비스 B | 있음 |
| `05-logout.jpg` | 로그아웃 완료 화면 | 있음 |
| `06-relogin.jpg` | 로그아웃 후 B 재접근 시 로그인 요구 | 있음 |
| `07-new-session.jpg` | Chrome 시크릿 창에서 B 접근 시 로그인 요구 | 있음 |
| `08-sign-request.jpg` | 문서(`sample.txt`)를 고른 서명 폼 (제출 결과 200) | 있음 |
| `08-sign-download.png` | 일반 Chrome 다운로드 목록의 `signature.sig` (256B, 완료) — 사용자 직접 캡처 | 있음 |
| `08-sign-download-size.png` | Finder 정보: `signature.sig` 256바이트 — 사용자 직접 캡처 | 있음 |
| `09-valid.jpg` | 검증 성공 | 있음 |
| `10-invalid.jpg` | 변조 문서 검증 실패 | 있음 |
| `11-invalid-signature.jpg` | 변조 서명 검증 실패 | 있음 |

정지 화면만으로는 "추가 로그인 없음"을 완전히 보여주기 어려우므로, 발표용으로는 T02→T03을 연속 화면 녹화하는 것을 권장합니다.

## 4. 사용자 수동 검증

| 항목 | 결과 |
|---|---|
| 일반 Chrome에서 실제 파일 선택 → 서명 → `signature.sig` 다운로드 (T08) | PASS — 사용자 직접 확인 (`08-sign-download.png`, `08-sign-download-size.png`) |
| B에서 파일 선택 UI로 검증 (T09~T11) | 서버 처리는 PASS(위 표). 파일 선택 대화상자로 직접 고르는 조작은 별도 기록 없음 |

## 5. 발견한 제한 사항

- Flask 내장 개발 서버를 사용하므로 시작 시 "development server" 경고가 출력됩니다(명세의 단일 프로세스 요구에 따른 선택).
- Keycloak 관리 콘솔에 "temporary admin user" 경고가 표시됩니다(개발 모드 bootstrap 관리자).
- Linux 호스트에서는 개인키 파일 소유 UID와 컨테이너 UID(10001)가 달라 읽기 권한 문제가 생길 수 있습니다(macOS에서는 문제없음, Linux는 미검증).
- Windows Docker Desktop 실행은 검증하지 않았습니다.
