# SignHub — 통합 구현 명세서

> 대상: Codex / AI 코딩 에이전트 | 상태: 설계 확정 | 범위: 로컬 교육용 MVP

## 0. 작업 지시

이 문서를 구현의 기준으로 사용한다. 기존 작업 디렉터리를 먼저 확인하고 사용자 파일을 보존한다. 비어 있다면 현재 디렉터리에 프로젝트를 생성한다. 별도 확인 없이 아래 명세대로 구현, 빌드, 테스트, README 작성까지 진행한다. 불필요한 기능이나 프레임워크를 추가하지 않는다. 호환성 문제로 변경이 필요하면 최소 변경만 하고 이유와 영향을 최종 보고에 기록한다. 사용자 승인 없이 원격 저장소에 push하거나 공개 배포하지 않는다.

## 1. 목적 및 완료 범위

암호와인증 과제의 목표는 Keycloak으로 두 독립 웹 서비스의 SSO를 구현하고 실제로 검증하는 것이다. 가점용 암호학 기능으로 RSA 전자서명을 적용한다.

- A(Sign): 로그인 후 문서 업로드 → 서비스 개인키로 서명 → `.sig` 다운로드.
- B(Verify): 로그인 후 문서와 서명 파일 업로드 → 공개키로 검증 → 성공/실패 표시.
- 동일 브라우저에서 A 로그인 후 B 접근 시 자격증명을 다시 입력하지 않는다.
- 통합 로그아웃 후 양쪽 서비스 재접근 시 인증을 요구한다. 새 브라우저 세션에서도 인증을 요구한다.
- 서비스 A와 B는 독립적으로 실행하며 직접 API 통신하지 않는다. 사용자가 파일을 직접 옮긴다.
- 제외: 회원가입, 역할별 권한, 사용자별 키, PKI, 문서/서명 이력 저장, 앱 DB, 클라우드 배포, 성능 평가, 복잡한 프론트엔드.
- 서명은 서비스 A의 키 소유를 기반으로 한 문서 무결성 및 서명 진위 검증이다. 개인별 서명이나 법적 부인방지 기능을 주장하지 않는다.

## 2. 기술 스택 및 구성

| 항목 | 확정안 |
|---|---|
| 언어 | Python 3.12 |
| 웹 | Flask, Jinja2, HTML, CSS |
| UI | 한국어 (코드 식별자와 API 경로는 영어) |
| 인증 | Keycloak, OIDC Authorization Code + PKCE S256, Authlib |
| 암호학 | cryptography, RSA-2048 PSS, SHA-256 |
| 세션 | Flask 쿠키 + 서버 측 인메모리 인증 세션 |
| 실행 | Docker Compose, 컨테이너 3개 |
| 테스트 | pytest, 실제 브라우저 수동 검증 |

실행 시점에 호환되는 Keycloak 이미지 태그 및 Python 패키지 버전을 확인하고 정확한 버전을 고정한다. `latest` 태그 및 무제한 버전 범위를 사용하지 않는다. Keycloak은 로컬 개발 모드와 내장 개발용 저장소를 사용하며 별도의 DB 컨테이너를 두지 않는다. Flask 앱은 단일 프로세스에서 동작하고 debug/reloader를 끈다.

```mermaid
flowchart TD
    U[사용자 브라우저] --> A[서비스 A :5001]
    U --> B[서비스 B :5002]
    U --> K[Keycloak :8080]
    A <-->|OIDC| K
    B <-->|OIDC| K
    PA[개인키] --> A
    PB[공개키] --> B
```

| 구성 요소 | 브라우저 주소 | Compose 내부 서비스 이름 |
|---|---|---|
| Keycloak | http://localhost:8080 | keycloak |
| 서비스 A | http://localhost:5001 | service-a |
| 서비스 B | http://localhost:5002 | service-b |

호스트 포트는 `127.0.0.1`에만 바인딩한다. 모든 브라우저 주소는 localhost로 통일하고 127.0.0.1과 혼용하지 않는다.

## 3. 디렉터리 구조

```text
SignHub/
├── IMPLEMENTATION.md
├── README.md
├── docker-compose.yml
├── .env.example
├── .gitignore
├── keycloak/
│   └── realm.json
├── keys/
│   └── generate_keys.py
├── service-a/
│   ├── app.py
│   ├── requirements.txt
│   ├── Dockerfile
│   ├── templates/index.html
│   └── static/style.css
├── service-b/
│   ├── app.py
│   ├── requirements.txt
│   ├── Dockerfile
│   ├── templates/index.html
│   └── static/style.css
├── tests/
│   ├── test_crypto.py
│   └── test_auth.py
└── docs/
    ├── test-results.md
    └── screenshots/
```

작은 공통 인증 모듈을 두어 중복 구현을 줄여도 된다. 이 경우 Docker 빌드 컨텍스트와 COPY 경로를 정확하게 설정한다. 개인키와 비밀값이 빌드 이미지 또는 Git에 들어가지 않도록 한다 (`.gitignore`, `.dockerignore`, 읽기 전용 볼륨 사용).

## 4. Keycloak 설정

Realm `signhub`, 테스트 사용자 `student` 한 명, Confidential OIDC Client 두 개 (`sign-service`, `verify-service`). Realm JSON 자동 import를 사용한다. 등록 비활성화, Standard Flow 활성화, PKCE S256 강제, Implicit Flow/Direct Access Grants/Service Accounts 비활성화. 기본 테마 유지, 한국어 로케일 활성화 및 기본 언어 ko 지정. 테스트 사용자에게 불필요한 초기 필수 동작(비밀번호 변경 등)을 부과하지 않는다.

| 설정 | sign-service | verify-service |
|---|---|---|
| Redirect URI | http://localhost:5001/callback | http://localhost:5002/callback |
| Post logout redirect URI | http://localhost:5001/logged-out | http://localhost:5002/logged-out |
| Backchannel logout URL | http://service-a:5001/backchannel-logout | http://service-b:5002/backchannel-logout |
| Backchannel logout session required | true | true |

와일드카드 redirect URI 사용 금지. 브라우저에서 직접 토큰 API를 호출하지 않으므로 불필요한 CORS 허용을 하지 않는다. 각 클라이언트에 별도 secret을 부여한다. `.env.example`에는 예시 또는 placeholder만 두고 실제 비밀값은 `.env`로 관리한다. Realm import가 환경변수 치환을 실제 지원하는지 사용 버전에서 확인하며, 미지원 시 실행 전 로컬 설정 생성 방식을 사용한다. 이미 import된 realm에 대한 변경이 자동 적용되지 않는 점을 README에 명시한다.

### 4.1 컨테이너 주소 및 OIDC issuer

가장 주의할 부분이다. 브라우저의 인증 요청 및 로그아웃 URL은 반드시 `http://localhost:8080`을 사용한다. 앱 컨테이너에서 localhost는 Keycloak이 아니다.

- Keycloak의 canonical issuer를 `http://localhost:8080/realms/signhub`로 고정하고 discovery 응답의 issuer 및 실제 발급 토큰의 iss가 일치하는지 검증한다.
- Flask 서버의 discovery 접근, token 교환, JWKS 조회 등 서버 간 HTTP 호출은 `http://keycloak:8080` 내부 주소를 사용하도록 분리한다. discovery를 내부 주소에서 읽되 반환된 endpoint 중 서버 간 호출용 URL만 명시적으로 내부 주소로 설정하는 방식 등을 사용한다. 브라우저용 authorization/end-session URL과 검증용 issuer는 바꾸지 않는다.
- Authlib가 실제로 사용하는 metadata와 issuer 검증 설정을 확인한다. issuer/audience 검증을 끄거나 JWT 서명 검증을 생략하여 문제를 우회하지 않는다.
- Keycloak 준비 완료 후 앱이 시작되거나 discovery를 재시도하도록 readiness 처리를 한다. 무조건적인 고정 sleep에 의존하지 않는다.

## 5. 인증 및 세션

### 5.1 로그인

1. 사용자가 A의 `/`에 접근한다. 유효한 앱 세션이 없다면 `/login`으로 이동한다.
2. Authlib를 통해 Keycloak authorization endpoint로 redirect한다. scope는 `openid profile`, state/nonce/PKCE verifier는 요청별로 생성한다.
3. 사용자는 Keycloak 기본 로그인 화면에서 인증한다. Keycloak이 브라우저 SSO 세션을 수립하고 authorization code를 반환한다.
4. A의 `/callback`에서 code를 서버 측에서 교환한다. client secret 및 PKCE verifier를 사용한다.
5. ID token의 서명, iss, aud, exp, nonce, 필요한 경우 azp를 검증하고 state를 확인한다. 검증 실패는 인증 실패로 처리한다. 허용된 알고리즘을 제한하고 JWKS의 키 회전을 고려한다.
6. 유효한 사용자 정보(sub, preferred_username, sid)를 기반으로 새로운 앱 세션을 만든다. UI에 사용자 이름을 표시한다.
7. 같은 브라우저에서 B에 접근하면 B도 별도로 OIDC 요청을 수행한다. Keycloak의 기존 SSO 세션으로 추가 ID/PW 입력 없이 B 전용 code/token을 발급받고 B의 앱 세션을 생성한다.

A의 쿠키나 토큰을 B에 전달해 인증하지 않는다. Keycloak SSO 세션과 앱 세션을 구분한다.

### 5.2 세션 저장 및 보호

- 쿠키 이름은 A `signhub_a_session`, B `signhub_b_session`; 각 앱의 Flask SECRET_KEY도 별도로 설정한다. localhost 쿠키는 포트로 격리되지 않으므로 반드시 서로 다른 이름을 사용한다.
- Flask 서명 쿠키에는 임의의 앱 세션 ID와 일시적인 OIDC 요청 상태만 유지한다. 토큰은 쿠키나 HTML에 넣지 않는다. 인증된 사용자의 신원, Keycloak sid, 필요한 ID token(로그아웃 힌트), 만료 시각은 서버의 인메모리 저장소에 둔다.
- 앱 세션 ID는 충분히 긴 난수로 발급하며 로그인 성공 시 교체한다. sid와 앱 세션 ID를 연결하고 필요한 동시 접근은 lock으로 보호한다.
- 보호 경로는 매 요청 서버 측 세션 존재 여부와 만료 여부를 검사한다. 만료된 세션은 제거한다. 실습 기본 세션 수명은 5분(초기 ID token exp를 넘지 않음)으로 두고 필요하면 새 OIDC 흐름으로 재인증한다. refresh token 자동 갱신은 구현하지 않는다.
- Cookie HttpOnly=true, SameSite=Lax, Domain 미지정, 로컬 HTTP에서만 Secure=false. 실제 운영 환경에서는 HTTPS 및 Secure 쿠키가 필수임을 명시한다.
- 사용자 POST 요청(`/sign`, `/verify`, `/logout`)에는 세션에 연결된 CSRF 토큰 검증을 적용한다. 인증되지 않은 기능 호출은 401, CSRF 실패는 400 또는 403으로 일관되게 처리한다.
- 토큰, 비밀번호, client secret, 개인키, 문서 원문은 로그에 기록하지 않는다.

### 5.3 통합 로그아웃

1. A 또는 B의 `/logout` POST에서 CSRF 검증 후 로컬 세션을 무효화하고 쿠키를 제거한다.
2. 브라우저를 Keycloak RP-Initiated Logout endpoint로 이동시킨다. `id_token_hint`, 등록된 `post_logout_redirect_uri`, 필요한 `state`를 사용한다.
3. Keycloak이 SSO 세션을 종료하고 각 앱의 backchannel logout URL에 logout_token을 POST한다.
4. 각 앱은 logout_token의 서명, issuer, audience, iat 및 존재하는 exp, jti, backchannel logout events claim, sid/sub를 검증한다. nonce가 있으면 거부한다. iat 허용 범위 및 jti 재사용 방지를 적용한다. 정상 토큰에는 sid가 존재하도록 구성하고 해당 sid에 연결된 세션을 모두 제거한다. 이미 제거된 세션은 정상적인 멱등 처리로 응답한다. 지원하는 버전의 실제 logout token 형식에 맞춰 구현하고 임의 토큰을 신뢰하지 않는다.
5. `/backchannel-logout`은 브라우저 쿠키나 CSRF 토큰을 요구하지 않는다. 대신 서명된 logout_token 검증을 반드시 거친다. 실패 시 400을 반환하고 세션은 변경하지 않는다.
6. 공개 `/logged-out` 페이지에 로그아웃 완료 문구와 다시 로그인 링크를 제공한다. 보호 페이지로 자동 이동시켜 사용자가 로그아웃 결과를 확인하지 못하게 하지 않는다.
7. 양쪽 앱의 기존 브라우저 쿠키가 남아 있어도 서버 측 세션은 무효여야 한다. A/B에 재접근하면 Keycloak 인증이 다시 요구되는지 실제 검증한다.

이 기능은 단일 프로세스 로컬 실습용이다. 프로세스 재시작 시 앱 세션이 사라지며, 운영 환경의 분산 세션/로그아웃 전달 보장까지 지원하지 않는다.

## 6. 전자서명 구현

### 6.1 키 관리

`keys/generate_keys.py`에서 RSA-2048 키 쌍(공개 지수 65537)을 생성한다. 개인키는 PEM PKCS#8, 공개키는 PEM SubjectPublicKeyInfo 형식으로 저장한다. 로컬 무인 실행을 위한 암호화되지 않은 개인키 파일은 접근 권한을 제한하고 A에만 읽기 전용으로 마운트한다. B에는 공개키만 마운트한다. 키가 이미 존재하면 덮어쓰지 않고, 한쪽만 존재하거나 키 쌍이 불일치하면 명확한 오류로 종료한다. 생성 키 파일은 모두 Git에서 제외한다. 공개키는 비밀이 아니지만 생성물 관리의 단순화를 위해 함께 제외한다.

### 6.2 서명 및 검증 규격

- 입력: 파일 확장자 제한 없음. 문서당 최대 10 MiB(10 × 1024 × 1024 bytes). 빈 파일도 유효한 바이트열로 취급한다.
- 알고리즘: RSA-PSS, SHA-256, MGF1(SHA-256), salt length 32 bytes. 두 서비스는 동일한 파라미터를 사용한다.
- 원본 바이트를 `private_key.sign(data, pss_padding, hashes.SHA256())`에 전달한다. 라이브러리에서 해시를 계산하므로 별도로 해시한 값을 다시 해싱하지 않는다.
- B에서는 `public_key.verify(signature, data, pss_padding, hashes.SHA256())`로 검증한다. `InvalidSignature`는 정상적인 검증 실패 결과로 처리한다.
- RSA-2048 서명은 256 bytes의 바이너리이며 `signature.sig`라는 이름으로 다운로드한다. Content-Type은 application/octet-stream, Content-Disposition은 attachment로 설정한다.
- B는 서명 파일 길이가 256 bytes인지 확인하고 잘못된 입력은 한국어 오류 메시지로 처리한다.
- 문서와 서명은 메모리에서 처리하고 영구 저장하지 않는다. 전체 multipart 요청에는 문서 10 MiB와 서명 및 헤더 오버헤드를 허용하는 상한(예: 11 MiB)을 적용하고, 각 파일의 크기도 따로 검증한다. Flask/Werkzeug의 기본 임시 파일 스풀링 동작을 고려하여 메모리 처리 원칙을 유지한다.
- 파일 내용을 HTML로 렌더링하거나 실행하지 않는다. 업로드 파일 경로를 신뢰하지 않는다.
- 정상 서명 검증 성공은 서비스 A의 키와 문서가 일치한다는 의미이지, 로그인한 사용자 개인이 서명했다는 증명이나 문서의 기밀성 보장이 아니다.

## 7. HTTP Endpoint 및 UI

| Method | 경로 | 대상 | 인증/동작 |
|---|---|---|---|
| GET | `/` | A/B | 유효한 세션 필요, 없으면 로그인으로 이동 |
| GET | `/login` | A/B | OIDC 인증 시작 |
| GET | `/callback` | A/B | OIDC 응답 검증 및 세션 생성 |
| POST | `/logout` | A/B | 세션 및 CSRF 검증, 통합 로그아웃 |
| POST | `/backchannel-logout` | A/B | logout_token 검증, 해당 세션 무효화 |
| GET | `/logged-out` | A/B | 공개 로그아웃 완료 화면 |
| POST | `/sign` | A | 인증/CSRF 확인, `document` 파일 서명 및 다운로드 |
| POST | `/verify` | B | 인증/CSRF 확인, `document`, `signature` 파일 검증 |

비인증 상태의 암호학 기능 요청은 HTTP 401, 누락 또는 잘못된 입력은 400, 요청 크기 초과는 413으로 처리한다. 정상적으로 처리한 서명 검증은 서명이 불일치하더라도 HTTP 200과 검증 실패 화면을 반환한다. 서버 오류에는 스택 트레이스를 노출하지 않는다.

### 7.1 공통 UI

한국어 단일 페이지, 순수 CSS, 외부 CDN이나 JS 프레임워크 없이 구현한다. 상단에는 SignHub, 서비스 구분, 로그인한 사용자 이름, 인증 완료 표시, 로그아웃 버튼을 둔다. 서로 이동할 수 있는 링크를 제공한다. HTML lang=ko, UTF-8, 적절한 label 및 반응형 폭을 사용한다. 로그인 페이지는 Keycloak 기본 테마와 한국어 로케일을 사용한다.

### 7.2 서비스 A 화면

```text
SignHub | 서비스 A                       로그아웃
로그인 사용자: student · 인증 완료

문서 전자서명
문서에 대한 전자서명을 생성합니다.

문서 파일  [파일 선택]
최대 10MB
[전자서명 생성 및 다운로드]

서명 검증 서비스로 이동 →
```

서명 버튼은 HTML multipart form 제출로 구현한다. 다운로드 완료 메시지를 위해 복잡한 JS를 추가하지 않는다. 다운로드 자체와 브라우저 다운로드 목록으로 성공을 확인할 수 있다.

### 7.3 서비스 B 화면

```text
SignHub | 서비스 B                       로그아웃
로그인 사용자: student · 인증 완료

전자서명 검증
문서와 전자서명 파일을 업로드하세요.

문서 파일      [파일 선택]
전자서명 파일  [파일 선택]
[전자서명 검증]

검증 결과: 검증 성공 / 검증 실패
← 전자서명 서비스로 이동
```

성공 메시지: `검증 성공 — 서비스의 공개키와 문서의 전자서명이 일치합니다.` (녹색)
실패 메시지: `검증 실패 — 문서 또는 서명이 변경되었거나 일치하지 않습니다.` (빨간색)
색상만으로 의미를 전달하지 않는다. 오류와 결과는 한국어로 표시한다.

## 8. 실행 환경 및 초기화

- Compose 서비스는 `keycloak`, `service-a`, `service-b` 세 개만 사용한다. 별도 앱 DB나 프록시 컨테이너는 추가하지 않는다.
- Keycloak 설정과 데이터 저장소를 로컬 볼륨으로 유지한다. 개발 모드 및 HTTP를 사용한다는 제한을 README에 명시한다.
- `.env`에 관리자 자격증명, 테스트 사용자 비밀번호, 각 클라이언트 secret 및 각 Flask SECRET_KEY를 둔다. 랜덤 secret을 생성하고 명령행이나 로그에서 값을 노출하지 않는다.
- 키 생성 및 초기 설정을 로컬에서 수행하는 간단한 방법을 제공한다. 호스트 Python 설치가 없는 사용자도 Docker Compose run 등으로 초기화할 수 있도록 한다. 초기화 명령과 실제 빌드/실행 명령은 README에서 순서대로 재현 가능하게 설명한다.
- 키 마운트 경로를 실제 파일로 검증하며 파일이 없으면 애플리케이션 시작 전에 명확히 실패한다. Windows Docker Desktop에서도 동작 가능한 상대 경로를 사용한다.
- 초기화 이후 실행: `docker compose up --build`. 종료: `docker compose down`. 전체 초기화가 필요한 경우 `docker compose down -v`가 데이터 삭제를 동반한다는 점을 설명한다. 사용자 승인 없이 기존 볼륨을 삭제하지 않는다.
- 사용자 접속: http://localhost:5001 및 http://localhost:5002. 관리자 콘솔: http://localhost:8080/admin/.

## 9. 구현 및 검증 순서

1. 프로젝트 파일, 의존성, 초기화 방식 및 Docker Compose 구성 작성.
2. Keycloak Realm/Client/User 자동 설정 및 readiness 확인.
3. 두 Flask 앱의 독립 실행, 인증 및 쿠키 분리 구현.
4. A→B SSO 동작 확인 및 RP-Initiated/Back-Channel Logout 구현.
5. RSA 키 생성, 서명 및 검증 구현.
6. 한국어 UI 및 예외 처리 적용.
7. pytest와 실제 컨테이너 환경에서 통합 테스트 수행.
8. README와 테스트 결과 작성. 화면 캡처가 가능하면 수집하고 불가능하면 사용자 수동 검증 절차를 제공한다.

## 10. 테스트 명세

다음은 기대 결과이며 실측 결과가 아니다. 테스트 결과는 실제로 실행한 경우에만 PASS/FAIL로 기록한다.

| ID | 검증 절차 | 기대 결과 | 검증 유형 |
|---|---|---|---|
| T01 | 새 브라우저에서 A 접속 | Keycloak 로그인 화면 | 브라우저 |
| T02 | student로 로그인 | A 화면 및 사용자명 표시 | 브라우저 |
| T03 | 동일 브라우저에서 B 이동 | ID/PW 재입력 없이 B 화면 표시 | 브라우저 |
| T04 | A/B 모두 로그인 상태에서 A 로그아웃 후 A 재접근 | 재인증 요구 | 브라우저 |
| T05 | 위와 동일한 로그아웃 직후 B 재접근(재로그인 없이 별도 확인) | 기존 B 세션도 무효, 재인증 요구 | 브라우저 |
| T06 | 새로운 시크릿 세션에서 B 접근 | 재인증 요구 | 브라우저 |
| T07 | 인증 쿠키 없이 /sign 및 /verify POST | 각각 401 | pytest/HTTP |
| T08 | A에서 문서 서명 | 256-byte signature.sig 다운로드 | 브라우저/pytest |
| T09 | B에 원본 문서와 서명 제출 | 검증 성공 | 브라우저/pytest |
| T10 | 문서 바이트 하나 변경 후 원래 서명 제출 | 검증 실패 | 브라우저/pytest |
| T11 | 서명 바이트 하나 변경 후 원본 문서 제출 | 검증 실패 | 브라우저/pytest |

추가 자동화 검사: 다른 공개키로 검증 실패, 파일 누락/초과 크기/잘못된 서명 길이 처리, 유효하지 않은 CSRF 거부, A/B 쿠키 분리, 세션 만료, 위조 logout_token 거부, 유효 logout_token에 의한 sid 세션 삭제 및 반복 요청 처리. 인증 관련 단위 테스트에는 명시적인 테스트용 키 및 모의 응답을 사용할 수 있으나 실제 Keycloak 연동 검증을 대체하지 않는다.

통합 로그아웃 검증은 Keycloak 로그아웃 성공 화면만으로 PASS 판정하지 않는다. 이미 로그인한 상대 서비스의 보호 페이지 또는 기능 요청이 실제로 거부되는지 확인한다. T04/T05를 수행할 때 중간에 다시 로그인하지 않는다. 필요하면 각각 독립적인 시나리오로 반복하고 B에서 시작하는 역방향 로그아웃도 확인한다.

### 10.1 화면 캡처 계획

| 파일명 예시 | 내용 |
|---|---|
| 01-keycloak-realm.png | Realm 및 Client 구성(비밀값 가림) |
| 02-login.png | 최초 Keycloak 로그인 화면 |
| 03-sign-authenticated.png | 서비스 A 인증 완료 화면 |
| 04-verify-sso.png | 동일 브라우저에서 서비스 B 접근 성공 |
| 05-logout.png | 로그아웃 완료 화면 |
| 06-relogin.png | 로그아웃 후 재인증 요구 |
| 07-new-session.png | 시크릿 브라우저 재인증 요구 |
| 08-sign-download.png | 서명 파일 다운로드 |
| 09-valid.png | 정상 문서 서명 검증 성공 |
| 10-invalid.png | 변조 문서 서명 검증 실패 |
| 11-invalid-signature.png | 변조 서명 검증 실패 |

정지 화면만으로 추가 로그인 없음을 완전히 입증하기 어려우므로 T02→T03은 연속적인 시연으로 촬영하는 것을 권장한다. 화면 캡처 및 영상에는 비밀번호, client secret, 토큰, 개인키 등 민감정보를 노출하지 않는다. 실행 화면을 합성하거나 테스트 결과를 꾸며내지 않는다.

`docs/test-results.md`에는 실행 날짜, 실제 이미지/패키지 버전, 실행 환경, 테스트별 절차, 관찰 결과, PASS/FAIL/NOT RUN, 증거 파일 경로 및 발견한 제한 사항을 기록한다.

## 11. README 및 제출물

README에는 프로젝트 목적, 두 서비스 기능, 구성도, 기술 스택, 초기 설정 및 실행 절차, 테스트 계정 준비 방법, SSO 시연 방법, 서명 시연 방법, 테스트 실행 명령, 로그아웃 원리, 교육용 한계를 포함한다. 실제 동작과 다른 명령을 기재하지 않는다.

과제 설명에서 PPT 10~20장 내외, 각 동작 검증의 실행 화면 캡처, 마지막 슬라이드에 GitHub 또는 프로젝트 공유 링크를 요구한다. 영상 제작 후 YouTube 링크 포함 및 암호학 적용 서비스는 각각 가점사항이다.

발표 자료는 다음 12장 구성을 기본으로 한다(이번 구현 작업에서는 자료 생성/영상 업로드를 하지 않음).

1. 제목 — SignHub: Keycloak SSO 기반 문서 전자서명 및 검증
2. 과제 목표 및 SSO 개념
3. 시스템 구성도
4. 구현 환경 및 기술 스택
5. Keycloak 설정(Realm, Client, User)
6. 서비스 A 구현 및 로그인 결과
7. 서비스 B 구현 및 SSO 검증
8. 로그아웃 및 새로운 브라우저 세션 검증
9. OIDC 및 Keycloak SSO 동작 원리
10. RSA-PSS/SHA-256 적용 원리 및 서명 생성
11. 정상/변조 문서 검증 결과 및 실습 소감
12. GitHub/프로젝트 공유 링크 및 YouTube 링크(실제 업로드 후)

## 12. 완료 기준 및 최종 보고

- [ ] 초기 설정 후 Compose 서비스 3개가 실제 실행된다.
- [ ] 두 서비스가 독립적인 OIDC Client로 인증하며 사용자 이름을 한국어 UI에 표시한다.
- [ ] 실제 브라우저에서 A→B SSO와 통합 로그아웃, 새 세션 재인증이 검증된다.
- [ ] 비인증 기능 호출, 위조 로그아웃 토큰 및 CSRF 요청이 거부된다.
- [ ] 정상 문서 서명 및 검증, 변조 문서 및 변조 서명 검증 실패가 확인된다.
- [ ] 개인키 및 비밀값이 Git 추적 대상과 빌드 이미지에서 제외된다.
- [ ] 실제 실행 방법과 테스트 결과가 문서화된다.

Codex는 최종 보고에서 생성/수정 파일 목록, 실제 실행 명령, 테스트 결과와 미실행 항목, 필요한 사용자 수동 작업, 명세에서 변경한 사항 및 이유를 간단히 제시한다. Docker, 브라우저, 네트워크 등 환경 제약으로 검증하지 못한 항목을 성공으로 표시하지 않는다. 기능 구현 완료와 실제 통합 검증 완료를 구분한다.

---

설계 출처: 과제 설명.txt 및 사용자와 확정한 SignHub 설계 75개 항목(UI 한국어). 본 문서의 세부 실행 기본값은 구현 일관성을 위한 보완이며 실제 호환성은 구현 시 확인한다.
