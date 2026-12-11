# SignHub — Keycloak SSO 기반 문서 전자서명 및 검증

암호와인증 과제용 로컬 교육 MVP입니다. Keycloak으로 독립된 두 웹 서비스의 SSO(Single Sign-On)를 구현하고, 가점 항목으로 RSA 전자서명을 적용했습니다.

| 서비스 | 주소 | 기능 |
|---|---|---|
| 서비스 A (Sign) | http://localhost:5001 | 로그인 후 문서 업로드 → 서비스 개인키로 서명 → `signature.sig` 다운로드 |
| 서비스 B (Verify) | http://localhost:5002 | 로그인 후 문서와 서명 파일 업로드 → 공개키로 검증 → 성공/실패 표시 |
| Keycloak | http://localhost:8080 | OIDC 인증 서버 (관리 콘솔: http://localhost:8080/admin/) |

- A에서 로그인한 뒤 같은 브라우저로 B에 들어가면 ID/PW를 다시 입력하지 않습니다.
- 어느 한쪽에서 로그아웃하면 양쪽 서비스가 모두 다시 인증을 요구합니다.
- A와 B는 서로 직접 통신하지 않습니다. 사용자가 서명 파일을 직접 옮깁니다.

## 구성도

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

## 기술 스택

| 항목 | 사용 |
|---|---|
| 언어 / 웹 | Python 3.12.16, Flask 3.1.3, Jinja2, 순수 HTML/CSS (한국어 UI) |
| 인증 | Keycloak 26.8.2, OIDC Authorization Code + PKCE(S256), Authlib 1.9.11, joserfc 1.8.0 |
| 암호학 | cryptography 51.0.1 — RSA-2048, PSS, MGF1(SHA-256), salt 32 bytes, SHA-256 |
| 세션 | Flask 서명 쿠키(앱 세션 ID만) + 서버 측 인메모리 세션 |
| 실행 | Docker Compose, 컨테이너 3개 (`keycloak`, `service-a`, `service-b`) |
| 테스트 | pytest 9.2.0 + 실제 브라우저 검증 |

모든 버전은 고정되어 있습니다 (`service-*/requirements.txt`, `docker-compose.yml`, `Dockerfile`).

## 디렉터리 구조

```text
.
├── docker-compose.yml        # 3개 컨테이너, 포트는 127.0.0.1에만 바인딩
├── .env.example              # 환경변수 예시 (실제 값은 .env, Git 제외)
├── keycloak/realm.json       # signhub realm, student 사용자, 클라이언트 2개 자동 import
├── keys/generate_keys.py     # RSA-2048 키 쌍 생성 (생성된 *.pem은 Git 제외)
├── scripts/init_env.py       # .env 랜덤 비밀값 생성
├── common/signhub_common/    # A/B 공통: OIDC·세션·CSRF·backchannel logout·RSA-PSS
├── service-a/                # 서명 서비스 (app.py, templates, static, Dockerfile)
├── service-b/                # 검증 서비스
├── tests/                    # pytest (test_crypto.py, test_auth.py)
└── docs/                     # test-results.md, screenshots/
```

## 초기 설정 및 실행

필요한 것: Docker Desktop (Compose v2 이상). 호스트에 Python이 없어도 됩니다.

### 1. 초기화 (최초 1회)

`.env`(랜덤 비밀값)와 RSA 키 쌍을 만듭니다. 두 스크립트 모두 기존 파일을 덮어쓰지 않습니다.

**Docker만 사용하는 경우** (macOS / Windows PowerShell / Linux 공통)

```bash
docker build -f service-a/Dockerfile -t signhub-service-a:local .
```

```bash
docker run --rm -v "${PWD}:/work" -w /work signhub-service-a:local python scripts/init_env.py
```

```bash
docker run --rm -v "${PWD}:/work" -w /work signhub-service-a:local python keys/generate_keys.py
```

> `.env`가 아직 없으면 `docker compose` 명령은 모두 실패합니다(필수 변수 검사). 그래서 초기화 이미지는 `docker build`로 직접 만듭니다.

**호스트 Python 3.12를 사용하는 경우**

```bash
python3 scripts/init_env.py
```

```bash
python3 -m pip install cryptography==51.0.1 && python3 keys/generate_keys.py
```

생성 결과:
- `.env`: 관리자 비밀번호, 테스트 사용자 비밀번호, 클라이언트 secret 2개, Flask SECRET_KEY 2개 (권한 0600)
- `keys/private_key.pem` (PKCS#8, 권한 0600) — 서비스 A에만 읽기 전용으로 마운트
- `keys/public_key.pem` (SubjectPublicKeyInfo) — 서비스 B에만 읽기 전용으로 마운트

### 2. 실행

```bash
docker compose up --build
```

Keycloak healthcheck가 통과한 뒤 두 앱이 시작됩니다. 앱은 시작할 때 discovery를 재시도하며(지수 백오프), 키 파일이 없으면 Compose가 컨테이너를 만들지 않습니다(`create_host_path: false`).

### 3. 종료

```bash
docker compose down
```

### 전체 초기화 (주의)

```bash
docker compose down -v
```

`-v`는 Keycloak 데이터 볼륨(`signhub_keycloak-data`)을 **삭제**합니다. Keycloak은 realm을 **처음 import할 때만** `realm.json`을 반영하므로(`IGNORE_EXISTING`), `realm.json`이나 `.env`의 secret을 바꿨다면 이 명령으로 볼륨을 지운 뒤 다시 실행해야 반영됩니다.

## 테스트 계정

- 사용자 이름: `student`
- 비밀번호: `.env`의 `SIGNHUB_TEST_USER_PASSWORD` 값
- Keycloak 관리자: `.env`의 `KEYCLOAK_ADMIN_USERNAME` / `KEYCLOAK_ADMIN_PASSWORD`

## SSO 시연 방법

1. 새 브라우저(또는 시크릿 창)에서 http://localhost:5001 접속 → Keycloak 한국어 로그인 화면
2. `student`로 로그인 → 서비스 A 화면에 "로그인 사용자: student · ✓ 인증 완료"
3. 화면 아래 "서명 검증 서비스로 이동 →" 클릭 → **ID/PW 입력 없이** 서비스 B 화면
4. 서비스 B에서 "로그아웃" → 로그아웃 완료 화면
5. 다시 로그인하지 않고 http://localhost:5001, http://localhost:5002 접속 → 둘 다 Keycloak 로그인 화면
6. 시크릿 창을 새로 열어 http://localhost:5002 접속 → 로그인 화면

## 전자서명 시연 방법

1. 서비스 A에서 임의의 문서(최대 10MB, 형식 무관)를 선택 → "전자서명 생성 및 다운로드" → `signature.sig`(256바이트) 다운로드
2. 서비스 B에서 같은 문서와 `signature.sig` 선택 → "전자서명 검증" → **검증 성공**(녹색, ✓)
3. 문서 내용을 한 글자 바꿔 저장한 뒤 원래 서명으로 검증 → **검증 실패**(빨간색, ✕)
4. 서명 파일을 hex 편집기 등으로 1바이트 바꾼 뒤 원본 문서로 검증 → **검증 실패**

## 테스트 실행

```bash
python3.12 -m venv .venv
```

```bash
.venv/bin/pip install -r requirements-dev.txt
```

```bash
.venv/bin/python -m pytest -q
```

pytest는 테스트용 IdP 키로 서명한 토큰과 모의 토큰 응답으로 인증 로직을 검사합니다(실제 Keycloak 불필요). 실제 Keycloak 연동 검증 결과는 [docs/test-results.md](docs/test-results.md)에 있습니다.

## 동작 원리

### OIDC 로그인과 SSO

1. 사용자가 A의 `/`에 접근 → 앱 세션이 없으면 `/login` → Keycloak authorization endpoint로 이동 (`scope=openid profile`, 요청마다 새 `state`·`nonce`·PKCE `code_verifier`).
2. Keycloak 로그인 성공 → 브라우저에 **Keycloak SSO 세션 쿠키**가 생기고 authorization code와 함께 A의 `/callback`으로 돌아옴.
3. A 서버가 code + client secret + PKCE verifier로 토큰을 교환하고, ID token의 서명(RS256, JWKS), `iss`, `aud`, `exp`, `nonce`, `azp`를 검증한 뒤 새 앱 세션을 만듭니다.
4. B에 접근하면 B도 **자기 클라이언트로 별도의 OIDC 요청**을 합니다. Keycloak SSO 세션이 이미 있으므로 로그인 화면 없이 B 전용 code/token이 발급됩니다. A의 쿠키나 토큰을 B에 넘기지 않습니다.

### 주소 분리 (컨테이너 환경)

브라우저가 가는 주소와 토큰의 `iss`는 `http://localhost:8080`으로 고정합니다(`KC_HOSTNAME`). 앱 컨테이너 안의 localhost는 Keycloak이 아니므로, 서버가 직접 호출하는 discovery·token·JWKS·userinfo만 `http://keycloak:8080`으로 바꿔 부릅니다. issuer/audience 검증은 끄지 않습니다.

### 세션 보호

- 쿠키 이름은 A `signhub_a_session`, B `signhub_b_session`이고 SECRET_KEY도 따로 씁니다. localhost 쿠키는 포트로 나뉘지 않기 때문입니다.
- 쿠키에는 임의의 앱 세션 ID와 OIDC 진행 중 임시 값(state 등)만 들어갑니다. 사용자 정보, Keycloak `sid`, ID token, 만료 시각은 서버 메모리에 둡니다.
- 앱 세션 수명은 5분(ID token `exp`를 넘지 않음)이며, 만료되면 OIDC로 다시 인증합니다. refresh token 갱신은 하지 않습니다.
- 쿠키: HttpOnly, SameSite=Lax, Domain 미지정, Secure=false(로컬 HTTP 전용).
- `/sign`, `/verify`, `/logout` POST는 세션에 묶인 CSRF 토큰을 검사합니다. 비인증 401, CSRF 실패 403, 입력 오류 400, 크기 초과 413.

### 통합 로그아웃

1. A 또는 B의 `/logout`(POST, CSRF 검증) → 로컬 세션 삭제 → Keycloak RP-Initiated Logout으로 이동 (`id_token_hint`, `post_logout_redirect_uri`, `state`).
2. Keycloak이 SSO 세션을 끝내고, 각 앱의 `/backchannel-logout`에 **logout_token**을 서버 간 POST로 보냅니다.
3. 각 앱은 logout_token의 서명, `iss`, `aud`, `iat`, `exp`, `jti`(재사용 거부), backchannel-logout `events`, `sid`를 검증하고 `nonce`가 있으면 거부합니다. 검증되면 그 `sid`에 연결된 앱 세션을 모두 삭제합니다.
4. 그래서 상대 서비스에 쿠키가 남아 있어도 서버 측 세션이 없으므로 다시 인증해야 합니다.

### 전자서명

- 서비스 A: `private_key.sign(문서 원본 바이트, PSS(MGF1(SHA-256), salt=32), SHA-256)` → 256바이트 서명
- 서비스 B: `public_key.verify(서명, 문서, 같은 파라미터)` → 불일치(`InvalidSignature`)는 정상적인 "검증 실패" 결과(HTTP 200)
- 문서와 서명은 메모리에서만 처리하고 저장하지 않습니다.

**의미의 한계**: 검증 성공은 "서비스 A가 가진 키로 이 문서에 서명했고 이후 바뀌지 않았다"는 뜻입니다. 로그인한 사용자 개인의 서명이나 법적 부인방지, 문서 기밀성을 보장하지 않습니다(사용자별 키·PKI 없음).

## 교육용 한계

- Keycloak **개발 모드**(`start-dev`, 내장 H2 저장소)와 **HTTP**를 사용합니다. 운영 환경에서는 HTTPS, Secure 쿠키, 정식 DB, 영구 관리자 계정이 필수입니다.
- Flask 내장 개발 서버(단일 프로세스, debug/reloader 꺼짐)를 사용합니다. 시작 로그의 "development server" 경고는 이 때문입니다.
- 앱 세션은 프로세스 메모리에 있으므로 컨테이너를 재시작하면 사라지며, 분산 세션이나 로그아웃 전달 보장은 지원하지 않습니다.
- 개인키는 로컬 무인 실행을 위해 암호화하지 않은 파일입니다.
- **Linux 호스트**: 컨테이너는 UID 10001로 실행됩니다. 개인키(0600)가 다른 UID 소유이면 서비스 A가 읽지 못할 수 있습니다. 이 경우 키 파일 소유자/권한을 조정하세요. macOS·Windows Docker Desktop에서는 그대로 동작합니다(macOS에서 확인).
- 회원가입, 역할 기반 권한, 사용자별 키, 이력 저장, 클라우드 배포는 범위 밖입니다.
