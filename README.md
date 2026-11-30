# Sandol Auth Relay

**Sandol Auth Relay**는 Keycloak 기반 인증 플로우를 챗봇 환경에 맞게 중계하는 **FastAPI 애플리케이션**입니다.
사용자 브라우저는 Relay를 통해 Keycloak과 상호작용하고, Relay는 발급받은 **Access Token**과 **Offline Refresh Token**을 챗봇 서버에 전달한 뒤 사용자를 지정된 경로로 리다이렉트합니다.

이 리포지토리는 내부 서비스 연동을 위한 참고 구현이며, 다양한 OIDC Relay 시나리오에도 응용할 수 있도록 설계되어 있습니다.

## 인증 정책 문서 위치

Auth-Relay 연동 이후의 MSA 인증 전파/JWKS 정책 문서는 `tuk_sandol_team` 레포의 `docs/`를 기준으로 관리합니다.

- `docs/README.md`
- `docs/auth-chatbot-auth-relay.md`
- `docs/auth-msa-communication.md`
- `docs/jwks-common-module-guideline.md`

---

## 목차

- [Sandol Auth Relay](#sandol-auth-relay)
  - [인증 정책 문서 위치](#인증-정책-문서-위치)
  - [목차](#목차)
  - [아키텍처 개요](#아키텍처-개요)
  - [인증 플로우](#인증-플로우)
  - [프로젝트 구조](#프로젝트-구조)
  - [필수 준비 사항](#필수-준비-사항)
  - [환경 변수](#환경-변수)
  - [클라이언트 설정 (`app/config/clients.json`)](#클라이언트-설정-appconfigclientsjson)
  - [시크릿 주입 규칙](#시크릿-주입-규칙)
  - [로컬 실행](#로컬-실행)
  - [Docker 실행](#docker-실행)
  - [주요 API](#주요-api)
    - [`POST /issue_login_link`](#post-issue_login_link)
    - [`GET /login/{lit}`](#get-loginlit)
    - [`GET /oidc/callback`](#get-oidccallback)
    - [`GET/POST /webhooks/kakao/unlink`](#getpost-webhookskakaounlink)
    - [`POST /webhooks/kakao/account-status`](#post-webhookskakaoaccount-status)
    - [`POST /webhooks/apple/notifications`](#post-webhooksapplenotifications)
    - [`POST /internal/account-deletions`](#post-internalaccount-deletions)
  - [챗봇 서버 토큰 관리 가이드](#챗봇-서버-토큰-관리-가이드)
  - [토큰 서명 및 검증](#토큰-서명-및-검증)
  - [탈퇴 정보 저장소](#탈퇴-정보-저장소)
  - [탈퇴 후속 처리](#탈퇴-후속-처리)
  - [앱 밖 연동 해제 처리](#앱-밖-연동-해제-처리)
  - [세션 스토리지](#세션-스토리지)
  - [개발 가이드](#개발-가이드)
  - [트러블슈팅](#트러블슈팅)
  - [라이선스](#라이선스)

---

## 아키텍처 개요

```
사용자 브라우저 ──┐
                 │    (1) 로그인 링크 발급
 Sandol Auth Relay ──┐
                     │    (2) Keycloak 인가 코드 획득
         Keycloak ───┤
                     │    (3) Offline Refresh Token 발급
 챗봇 서버 (Refresh Flow) ◀─┘
```

- Relay는 Authorization Code Flow를 **대리 수행**하여, Keycloak으로부터 Access Token과 Offline Refresh Token을 발급받습니다.
- Relay는 두 토큰을 챗봇 서버로 POST 전달합니다.
- 챗봇 서버는 Offline Token을 안전하게 저장하고, 이후 자체적으로 Access Token을 갱신합니다.
- 사용자는 Relay가 지정한 `redirect_after` 주소로 리다이렉트됩니다.

---

## 인증 플로우

1. **로그인 링크 요청 (`POST /issue_login_link`)**

    - 챗봇 서버가 사용자 ID, 콜백 URL, 클라이언트 키 등을 담아 Relay에 요청합니다.
    - `callback_url`은 `callback_url_allowlist`와 absolute URL exact match여야 하며, `redirect_after`는 safe relative path + `redirect_after_allowlist` 정책을 따릅니다.
    - Relay는 JWT 기반 LIT(Login Initiation Token)을 생성하고 로그인 URL을 반환합니다.

2. **사용자 로그인 (`GET /login/{lit}`)**

   - 사용자는 챗봇이 전달한 LIT 링크를 열어 Relay에 접근합니다.
   - Relay는 LIT을 검증하고, PKCE 파라미터(state/nonce/code_verifier)를 생성한 뒤 Keycloak 인가 엔드포인트로 리다이렉트합니다.

3. **Keycloak 콜백 (`GET /oidc/callback`)**

   - Keycloak이 Authorization Code와 state를 Relay로 콜백합니다.
   - Relay는 state 검증 후 `scope=openid offline_access`로 Authorization Code를 교환합니다.
   - Keycloak은 Access Token과 Offline Refresh Token을 모두 반환합니다.

4. **챗봇 서버 알림**

   - Relay는 아래와 같은 payload를 챗봇 서버 콜백 URL로 POST합니다.
   - 챗봇은 Offline Token을 안전하게 저장하고, 필요할 때마다 `/token`에 `grant_type=refresh_token` 요청을 보내 Access Token을 재발급받습니다.

   ```jsonc
   {
     "relay_access_token": "<access_token>",
     "offline_refresh_token": "<refresh_token>",
     "issuer": "https://auth.example.com/realms/example",
     "aud": "sandol-kakao-bot",
     "chatbot_user_id": "user-123",
     "client_key": "sandol-kakao-bot",
     "ts": 1700000000,
     "nonce": "<random>"
   }
   ```

5. **사용자 최종 리다이렉트**

    - Relay는 사용자의 브라우저를 `redirect_after` 경로(허용 목록 내)로 리다이렉트합니다.
    - 허용되지 않은 `redirect_after`는 `/`로 fallback됩니다.

---

## 프로젝트 구조

```
app/
├─ config/
│  ├─ config.py          # 전역 설정, 클라이언트 로더, 로그 설정
│  └─ clients.json       # 클라이언트별 Keycloak 설정
├─ routers/
│  └─ auth.py            # 인증 관련 FastAPI 라우터
├─ schemas/
│  └─ auth.py            # Pydantic 스키마 정의
├─ utils/
│  ├─ __init__.py        # PKCE, LIT, 클라이언트 유틸 함수
│  ├─ kc_client.py       # KeycloakOpenID 헬퍼
│  ├─ security.py        # HMAC 서명 및 타임스탬프 검증
│  └─ storage.py         # diskcache 기반 세션 스토리지
main.py                  # FastAPI 엔트리포인트
pyproject.toml           # uv/PEP 621 기반 의존성 관리
docker-compose.yml       # 로컬 테스트용
```

---

## 필수 준비 사항

- Python 3.11 이상
- [uv](https://github.com/astral-sh/uv)
- Keycloak Realm 및 클라이언트 설정

  - 루트 compose에서는 `.env`의 `SERVICE_DOMAIN`이 Keycloak `KC_HOSTNAME`으로 주입됩니다.
  - 변수명을 `KC_HOSTNAME`으로 두지 않은 이유는 같은 도메인 값을 Keycloak 외 다른 서비스 설정에서도 재사용할 수 있도록 공통 이름으로 관리하기 위해서입니다.

  - **Standard Flow Enabled**
  - **Redirect URI**에 Relay 콜백 등록
  - **Client Scopes**에 `offline_access` 추가
- 챗봇 서버 (토큰 저장 및 갱신 담당)

---

## 환경 변수

| 이름 | 설명 | 기본값 |
| ------------------------------ | --------------------------------- | ------------------------------- |
| `BASE_URL`                     | Relay의 외부 접근 URL                  | `https://relay.example.com`     |
| `JWT_SECRET`                   | LIT 서명용 HS256 키                   | `dev-secret-please-change`      |
| `RELAY_TO_CHATBOT_HMAC_SECRET` | 챗봇 서버로 전달 시 HMAC 서명용 시크릿          | `dev-hmac-secret-please-change` |
| `KAKAO_BOT_APP_ID`             | 카카오 연결 해제 웹훅 app_id 검증 값             | `""`                            |
| `KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY` | 카카오 앱 대표 어드민 키(웹훅 검증·연결 해제 공용) | `""`                            |
| `KAKAO_WEBHOOK_ALLOWED_ADMIN_KEYS` | 허용할 카카오 어드민 키 목록(콤마 구분)       | `""`                            |
| `STATE_TTL_SECONDS`            | state/nonce/code_verifier TTL (초) | `600`                           |
| `SANDOL_DELETION_KEY_ID`       | 탈퇴 정보 키 ID (Keycloak과 같은 값)     | `v1`                            |
| `SANDOL_DELETION_KEY`          | 탈퇴 정보 AES-256 키, 32바이트 Base64 (Keycloak과 같은 값) | `""` (없으면 503) |
| `DELETION_STORE_DIR`           | 탈퇴 정보 저장 위치                     | `.cache/deletions`              |
| `APPLE_TEAM_ID`                | 탈퇴 시 Apple 토큰 폐기: Apple Developer Team ID | `""` (없으면 일시 오류) |
| `APPLE_KEY_ID`                 | 탈퇴 시 Apple 토큰 폐기: Sign in with Apple 키 ID | `""` (없으면 일시 오류) |
| `APPLE_PRIVATE_KEY_PATH`       | 탈퇴 시 Apple 토큰 폐기: Sign in with Apple 개인키(.p8) 파일 경로 | `""` (없으면 일시 오류) |
| `HANDOL_BFF_INTERNAL_URL`      | 탈퇴 시 앱 푸시 기기 삭제: handol-bff 내부 기준 주소(root_path 포함, 예: `http://handol-bff:80/bff`) | `""` (비우면 이 단계를 건너뜀) |
| `HANDOL_BFF_HMAC_SECRET`       | 탈퇴 시 앱 푸시 기기 삭제: 요청 서명 비밀 (handol-bff `RELAY_CLIENT_SECRETS`와 같은 값) | `""` (주소만 있고 비면 일시 오류) |
| `KAKAO_REST_API_KEY`           | 카카오 계정 상태 변경 웹훅 SET의 `aud`(카카오 IdP 앱의 대표 REST API 키) | `""` (없으면 503) |
| `APPLE_CLIENT_IDS`             | Apple 서버 알림 JWT의 `aud`로 허용할 App ID·Services ID(콤마 구분) | `""` (없으면 503) |
| `KC_ADMIN_URL`                 | Keycloak 내부 주소(`/auth` 포함). 루트 compose가 `KC_INTERNAL_URL`로 주입 | `http://keycloak:8080/auth` |
| `KC_ADMIN_REALM`               | 사용자를 처리할 realm                    | `Sandori`                       |
| `KC_ADMIN_CLIENT_ID`           | Admin API용 서비스 계정 클라이언트 ID      | `""` (없으면 일시 오류)          |
| `KC_ADMIN_CLIENT_SECRET`       | 위 클라이언트 시크릿                       | `""` (없으면 일시 오류)          |
| `KC_KAKAO_IDP_ALIAS`           | 카카오 IdP alias                         | `Kakao`                         |
| `KC_APPLE_IDP_ALIAS`           | Apple IdP alias                          | `apple`                         |
| `ISSUE_LINK_AUTH_MODE`         | issue_login_link 서명 검증 모드(`off`/`warn`/`enforce`) | `warn`                          |
| `ISSUE_LINK_AUTH_SKEW_SECONDS` | 서명 timestamp 허용 오차(초), nonce 보관은 2배 | `300`                           |
| `<CLIENT>__ISSUE_LINK_SECRET`  | client별 요청 서명 비밀 (아래 규약 참고) | 없음                            |
| `DEBUG`                        | `true`일 경우 DEBUG 로그 출력            | `false`                         |
| `SESSION_CACHE_DIR`            | diskcache 저장 위치                   | `.cache/sessions`               |

로컬 실행 전 아래처럼 예시 파일을 복사해 `.env`를 만들고, `JWT_SECRET`/`RELAY_TO_CHATBOT_HMAC_SECRET` 등 시크릿 값을 실제 운영 값으로 교체하세요.

```bash
cp .env.example .env
```

---

## 클라이언트 설정 (`app/config/clients.json`)

```json
{
  "sandol-kakao-bot": {
    "server_url": "https://auth.example.com/",
    "realm": "example",
    "client_id": "sandol-kakao-bot",
    "redirect_uri": "{BASE_URL}/oidc/callback",
    "issuer": "https://auth.example.com/realms/example",
    "callback_url_allowlist": [
      "https://chatbot.example.com/users/callback"
    ],
    "redirect_after_allowlist": ["/", "/login"],
    "scope": "openid offline_access"
  }
}
```

---

## 시크릿 주입 규칙

- `clients.json`에 `client_secret`이 없으면 환경 변수에서 자동 주입합니다.

  1. `CLIENT_KEY`를 대문자로 변환 + `__SECRETS` 접미사 (예: `SANDOL_KAKAO_BOT__SECRETS`)
  2. 소문자 원형 + `__secrets` (예: `sandol-kakao-bot__secrets`)

- `issue_link_secret`(요청 서명 비밀)이 없으면 `CLIENT_KEY` 대문자 + `__ISSUE_LINK_SECRET`(예: `SANDOL_KAKAO_BOT__ISSUE_LINK_SECRET`)에서 주입합니다. Keycloak `client_secret`과 다른 값을 씁니다.

---

## 로컬 실행

```bash
uv sync
uv run uvicorn main:app --reload --host 0.0.0.0 --port 5600
```

`.env` 파일을 사용할 경우 `dotenv`를 통해 자동 로드하도록 설정할 수 있습니다.

---

## Docker 실행

```bash
docker compose up --build
```

---

## 주요 API

### `POST /issue_login_link`

- 챗봇 서버가 Relay에 로그인 링크를 요청합니다.
- 응답에는 로그인용 LIT 링크가 포함됩니다.
- 호출자는 아래 [요청 서명 규약](#issue_login_link-요청-서명-규약)으로 서명해야 합니다(`ISSUE_LINK_AUTH_MODE=enforce`일 때 미서명·위조·재전송은 401).

#### issue_login_link 요청 서명 규약

| 헤더 | 값 |
| --- | --- |
| `X-Relay-Client-Key` | 호출자 client_key (본문 `client_key`와 같아야 함) |
| `X-Relay-Timestamp` | epoch 초. relay 시각과 ±`ISSUE_LINK_AUTH_SKEW_SECONDS` 이내 |
| `X-Relay-Nonce` | 요청마다 새 값, `[A-Za-z0-9_-]{16,128}`. 재사용 시 거부 |
| `X-Relay-Request-Signature` | 아래 canonical 문자열의 HMAC-SHA256, base64url(패딩 제거) |

canonical 문자열(줄바꿈 `\n` 구분, 끝 줄바꿈 없음):

```text
SANDOL-RELAY-HMAC-V1
POST
/issue_login_link
<X-Relay-Timestamp>
<X-Relay-Nonce>
<X-Relay-Client-Key>
<요청 본문 바이트의 SHA-256 hex(소문자)>
```

- 경로는 relay 기준 경로(`/relay` 접두사 제외)라 게이트웨이(`https://<도메인>/relay/issue_login_link`)·직접(`http://auth-relay:8000/relay/issue_login_link`) 호출 모두 같습니다.
- 본문은 서명한 바이트 그대로 보내야 합니다(재직렬화 금지).
- 비밀: relay는 client별 `issue_link_secret`(`<CLIENT>__ISSUE_LINK_SECRET`), 호출자는 같은 값을 보관합니다(kakao-bot은 `RELAY_ISSUE_LINK_SECRET`).
- 검증 순서: 헤더·timestamp·nonce 형식 → client 비밀 조회 → 서명(상수 시간 비교) → 본문 client_key 일치 → nonce 1회 기록(diskcache). 서명이 맞은 요청만 nonce를 소비합니다.
- 실패 응답은 `401 {"detail": "unauthorized"}`뿐이고, 사유 코드(`missing_headers`, `bad_timestamp`, `timestamp_skew`, `bad_nonce`, `unknown_client`, `no_client_secret`, `bad_signature`, `client_mismatch`, `nonce_reused`)는 서버 로그에만 남깁니다. 비밀·서명값은 로그에 남기지 않습니다.
- 전환: `warn`(실패해도 통과, 경고 로그) → 호출자 서명 배포 → 로그에 실패가 없음을 확인 → `enforce`. nonce 캐시는 `SESSION_CACHE_DIR`의 diskcache를 쓰므로 여러 워커가 공유하지만, relay 인스턴스를 여러 대로 늘리면 캐시를 공유해야 합니다.

### `GET /login/{lit}`

- Relay가 LIT을 검증하고 Keycloak 인가 URL로 리다이렉트합니다.

### `GET /oidc/callback`

- Keycloak에서 Authorization Code와 state를 전달받습니다.
- Relay는 Code를 교환하여 **Access Token + Offline Refresh Token**을 발급받고, 챗봇 서버에 POST합니다.
- 챗봇 서버는 Offline Token을 저장하고 Refresh Flow로 Access Token을 갱신합니다.

### `GET/POST /webhooks/kakao/unlink`

- 카카오 OAuth2.0 Provider의 연결 해제 웹훅을 수신하며 `GET`, `POST` 모두 처리합니다.
- 인증 헤더는 `Authorization: KakaoAK {PRIMARY_ADMIN_KEY}` 형식이어야 하며, 대표 어드민 키와 검증합니다.
- 필수 파라미터는 `app_id`, `user_id`, `referrer_type`이며 `group_user_token`은 선택입니다.
- 어드민 키는 상수 시간으로 비교합니다.
- 모든 경우(사용자 없음/오류 포함) 3초 이내 `200 OK`로 응답합니다. 응답 본문은 사용하지 않습니다.
- 유효한 요청은 이벤트를 저장한 뒤 응답하고, 응답 후 백그라운드에서 [앱 밖 연동 해제 처리](#앱-밖-연동-해제-처리)를 합니다. 이 웹훅에는 이벤트 시각이 없어 받은 시각을 이벤트 시각으로 씁니다.
- 카카오 문서상 오류에도 200을 줘야 하므로, 저장 실패 시 카카오가 다시 보내지 않습니다(ERROR 로그로만 남음). 계정 상태 변경 웹훅을 함께 등록하면 같은 사용자 이벤트가 한 건으로 합쳐져 보완됩니다.

### `POST /webhooks/kakao/account-status`

- 카카오 [계정 상태 변경 웹훅](https://developers.kakao.com/docs/latest/ko/kakaologin/callback)을 받습니다. 본문은 SET(`Content-Type: application/secevent+jwt`)입니다.
- 검증: 헤더 `typ=secevent+jwt`, RS256 서명(공개키 `https://kauth.kakao.com/.well-known/jwks.json`, 1시간 캐시, 모르는 `kid`면 한 번 다시 조회), `iss=https://kauth.kakao.com`, `aud=KAKAO_REST_API_KEY`, `KAKAO_BOT_APP_ID`가 있으면 `app_id` 일치.
- 처리 대상: `user-unlinked`(사유 무관, `ACCOUNT_DELETE`·`UNLINK_FROM_APPS` 등), `account-purged`. 그 밖의 이벤트는 검증 후 202만 응답합니다.

| 상황 | 응답 |
| --- | --- |
| 검증·저장 성공(처리 대상이 아닌 이벤트 포함) | `202`, 본문 없음 |
| 검증 실패 | `400` `{"err": "invalid_request" \| "invalid_key" \| "invalid_issuer" \| "invalid_audience", "description": ...}` (RFC 8935) |
| 공개키 조회 실패, `KAKAO_REST_API_KEY` 없음, 저장 실패 | `503` (카카오가 다시 보냄) |

### `POST /webhooks/apple/notifications`

- [Sign in with Apple 서버 알림](https://developer.apple.com/documentation/signinwithapple/processing-changes-for-sign-in-with-apple-accounts)을 받습니다. 본문은 `{"payload": "<JWT>"}`입니다.
- 검증: RS256 서명(공개키 `https://appleid.apple.com/auth/keys`), `iss=https://appleid.apple.com`, `aud`가 `APPLE_CLIENT_IDS` 중 하나. `events`는 객체와 JSON 문자열 모두 받습니다.
- `consent-revoked`·`account-deleted` → 연동 해제, `email-disabled` → `email_deliverable=false`, `email-enabled` → 속성 삭제. 그 밖의 type은 무시합니다.
- 응답: 성공 `200`, 검증 실패 `400`, 공개키 조회 실패·`APPLE_CLIENT_IDS` 없음·저장 실패 `503`.

### `POST /internal/account-deletions`

- Keycloak(user-deletion 확장)이 계정 삭제 직전에 내부망으로 호출합니다. 운영 주소는 `http://auth-relay:8000/relay/internal/account-deletions`입니다.
- 본문은 AES-256-GCM 암호문이며 `{"kid": "v1", "iv": "<base64>", "ciphertext": "<base64>"}` 형식입니다.
- 검증과 저장 후 `202`로 바로 응답하고, 후속 처리(Apple 토큰 폐기, 카카오 연결 해제)는 응답을 보낸 뒤 백그라운드에서 시작합니다. 자세한 내용은 [탈퇴 후속 처리](#탈퇴-후속-처리)를 보세요.

| 상황 | 응답 |
| --- | --- |
| 저장 성공 (같은 사용자는 최신 요청으로 바꾸고 처리 상태를 새로 시작, 더 오래된 재전송은 무시) | `202 {"event_id": ...}` |
| 게이트웨이를 거친 요청 (`X-Forwarded-For` 또는 `X-Real-IP` 있음) | `404` |
| 키가 없거나 형식이 틀림 | `503` |
| 형식 오류 (필드 없음, `kid` 불일치, 필수 값 없음, JSON 아님, `occurred_at`이 지금 기준 5분 전~1분 뒤 밖) | `400` |
| 복호화 실패 (위조 또는 다른 키) | `401` |
| 저장 실패 | `500` |

---

## 챗봇 서버 토큰 관리 가이드

1. **Relay로부터 Offline Token을 수신**

   ```json
   {
     "offline_refresh_token": "<refresh_token>"
   }
   ```

   → 안전하게 저장 (암호화 및 Vault/KMS 사용)

2. **Access Token 갱신**

   ```bash
   POST https://auth.example.com/realms/example/protocol/openid-connect/token
   grant_type=refresh_token
   client_id=sandol-kakao-bot
   client_secret=<secret>
   refresh_token=<offline_refresh_token>
   ```

3. **갱신 시 주의사항**

   - 응답에 새 `refresh_token`이 오면 반드시 교체 저장.
   - 401 응답 시 재로그인 필요.
   - Realm 설정의 Idle/Max Lifespan을 초과하면 만료됨.

4. **갱신 주기**

   - Access Token 만료 1분 전 혹은 401 응답 시 즉시 갱신.
   - 최소 20~25일 간격으로 한 번 이상 refresh 요청 수행 (Idle Timeout 초기화용).

---

## 토큰 서명 및 검증

- **LIT**: HS256(JWT_SECRET)
- **챗봇 콜백 서명**: canonical JSON 후 HMAC-SHA256(base64url)
- **Timestamp 검증**: `verify_timestamps`에서 허용 오차(`skew`) 체크

---

## 탈퇴 정보 저장소

- 위치는 `DELETION_STORE_DIR`(기본 `.cache/deletions`)이며, `diskcache.Cache` 기반으로 만료와 자동 삭제가 없습니다.
- 키는 `{realm}:{user_id}`입니다. 같은 사용자의 새 요청이 오면 최신 정보로 바꾸고 처리 상태를 새로 시작합니다(롤백된 탈퇴의 옛 기록이 남아 있어도 새 연동·토큰이 반영됨). 저장된 것보다 `occurred_at`이 이른 요청(재전송)은 무시합니다. 처리 중에 바뀌면 옛 처리 결과로 새 기록을 덮지 않고 끝난 뒤 바로 다시 처리합니다.
- 키 교체: `kid`는 하나만 받습니다(다르면 400이고 Keycloak은 탈퇴를 막습니다). `SANDOL_DELETION_KEY_ID`·`SANDOL_DELETION_KEY`는 Keycloak과 auth-relay를 **동시에** 바꿔야 합니다. 바꾸기 전에 저장된 미완료 기록은 옛 키로 암호화되어 있어 복호화 실패(일시 오류)가 되므로, 미완료 기록이 없을 때 바꿉니다.
- 받은 암호문 그대로와 찾기용 메타데이터(`event_id`, `realm`, `user_id`, `received_at`)만 저장합니다. 이메일과 refresh token은 평문으로 남지 않습니다.
- 후속 처리 결과로 `status`(`pending`/`failed`), `providers`(provider별 `result`·`attempts`·`last_error`), `last_error`(복호화 실패 등)가 더해집니다. 오류 코드만 남기고 토큰·키·응답 본문은 남기지 않습니다.
- 모든 provider가 성공하면(처리할 연동이 없을 때 포함) 레코드를 지우고, 최종 실패한 레코드는 남깁니다.
- 컨테이너를 다시 만들어도 남도록 `DELETION_STORE_DIR`을 볼륨에 두어야 합니다.

---

## 탈퇴 후속 처리

구현은 `app/utils/account_deletion_followup.py`입니다.

- **삭제 확인**: Keycloak 확장은 202를 받은 뒤 삭제를 커밋하며, 그 뒤 단계에서 롤백될 수도 있습니다. 그래서 provider 처리 전에 Admin API(`GET /users/{id}`)로 사용자가 실제로 지워졌는지(404) 확인합니다. 아직 있으면 `user_still_exists`로 재시도하고, 받은 지 7일이 지나도 있으면 롤백된 탈퇴로 보고 기록을 지웁니다(WARNING). 조회 실패는 일시 오류입니다. [앱 밖 연동 해제 처리](#앱-밖-연동-해제-처리)의 `KC_ADMIN_*` 서비스 계정을 같이 씁니다.
- **실행 시점**: 수신 저장 직후 커밋을 기다려 3초 뒤 1차 시도(응답 후 백그라운드), 이후 앱이 떠 있는 동안 매일 01:00(KST)에 `pending` 건을 재시도합니다. 받은 지(`received_at`) 7일이 지나도 일시 오류면 최종 실패로 확정합니다.
- **대상**: identities 중 `apple`, `kakao`만 처리합니다. 이미 성공했거나 최종 실패한 provider는 다시 부르지 않습니다. 앱 푸시 기기 삭제(handol-bff)는 연동 계정과 상관없이 탈퇴한 모든 사용자에게 합니다.
- **동시 처리 방지**: 같은 키는 한 번에 하나만 처리합니다. uvicorn 단일 프로세스를 전제로 한 메모리 잠금입니다.
- **Apple**: `POST https://appleid.apple.com/auth/revoke` (`client_id`, `client_secret`, `token=refresh_token`, `token_type_hint=refresh_token`). `client_secret`은 ES256 JWT(`kid`=`APPLE_KEY_ID`, `iss`=`APPLE_TEAM_ID`, `aud`=`https://appleid.apple.com`, `sub`=`client_id`, 5분 유효)입니다.
- **카카오**: `POST https://kapi.kakao.com/v1/user/unlink`, `Authorization: KakaoAK {KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY}`, `target_id_type=user_id`, `target_id=회원번호`.
- **앱 푸시 기기(handol-bff)**: `DELETE {HANDOL_BFF_INTERNAL_URL}/internal/users/{user_id}`. 헤더 `X-Relay-Timestamp`(epoch 초), `X-Relay-Signature`(`{"aud":"bff","method":"DELETE","sub":user_id,"ts":ts}`를 relay→chatbot 서명과 같은 정규화 JSON으로 만들어 `HANDOL_BFF_HMAC_SECRET`으로 HMAC-SHA256, base64url 패딩 제거). BFF가 그 사용자의 푸시 기기 등록과 알림 동의 이력을 지웁니다(없어도 204). 암호문이 필요 없어 복호화 실패와 상관없이 먼저 처리하고, 결과는 레코드 `providers.handol_bff`에 남깁니다. `HANDOL_BFF_INTERNAL_URL`이 비면 이 단계 자체를 건너뜁니다(handol-bff가 없는 환경).
- **최종 실패**: 레코드를 남기고 ERROR 로그를 씁니다. 사용자 알림 메일은 아직 없습니다(코드의 TODO).
- **보존 기한**: 최종 실패 레코드는 지우지 않으며 암호문에 이메일·Apple 토큰이 들어 있습니다. 보존 기한은 아직 정하지 않았습니다(코드의 TODO).
- **로그**: `apple`·`kakao`가 아닌 provider는 WARNING, 이미 폐기·해제로 보고 성공 처리한 경우(`invalid_grant`, `kakao_-101`)도 WARNING으로 남깁니다.

운영 체크리스트

- [ ] `KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY`가 Keycloak 카카오 IdP 앱(웹훅 앱과 같은 앱)의 대표 어드민 키인지 확인 (다른 앱 키면 모든 사용자가 `-101`로 성공 처리되어 실제로는 연결이 끊기지 않습니다)
- [ ] Apple .p8 키 파일을 마운트하고 `APPLE_TEAM_ID`·`APPLE_KEY_ID`·`APPLE_PRIVATE_KEY_PATH` 설정
- [ ] `DELETION_STORE_DIR`을 볼륨에 연결
- [ ] handol-bff를 쓰는 환경이면 `HANDOL_BFF_INTERNAL_URL`과 `HANDOL_BFF_HMAC_SECRET`(= handol-bff `RELAY_CLIENT_SECRETS`) 설정. auth-relay 컨테이너에서 그 주소로 handol-bff에 닿는지 확인(게이트웨이 공개 경로 `/bff/internal/`은 404로 막혀 있음). 주소가 틀리거나(예: `/bff` 누락 → 404) 비밀이 다르면(401) 7일 뒤 그 탈퇴 기록 전체가 최종 실패로 남습니다(Apple·카카오가 성공했어도 암호문이 지워지지 않음). 설정 직후 `provider=handol_bff, result=success` 로그를 확인합니다
- [ ] `account_deletion: final failure` ERROR 로그 모니터링

| Provider | 성공 (이미 폐기·해제 포함) | 최종 실패 (즉시) | 일시 오류 (매일 재시도, 7일 뒤 최종 실패) |
| --- | --- | --- | --- |
| Apple | `200`, `invalid_grant` | `refresh_token`·`client_id` 없음 | 네트워크 오류, `invalid_request`·`invalid_client` 등 그 밖의 오류, 429, 5xx, Apple 설정 누락·키 파일 오류 |
| 카카오 | `200`, `-101`(앱에 연결되지 않은 사용자) | 회원번호 없음, `-2`(잘못된 파라미터), `-103`(휴면·없는 계정) | 네트워크 오류, `-401`(어드민 키 오류) 등 그 밖의 코드, 5xx, `KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY` 없음 |
| handol-bff | `2xx` (기기가 없어도 204) | — | 네트워크 오류, `401`(비밀 불일치·서버 시각 차이 5분 초과), `503`(BFF에 비밀 미설정) 등 그 밖의 응답, `HANDOL_BFF_HMAC_SECRET` 없음 |
| 공통 | — | `received_at` 없음·형식 오류 (기한을 알 수 없음) | 저장된 암호문 복호화 실패(`SANDOL_DELETION_KEY` 교체·누락), 처리 중 예상 못 한 예외 |

---

## 앱 밖 연동 해제 처리

구현은 `app/utils/idp_events.py`입니다. 사용자가 카카오·Apple 쪽에서 연결을 끊거나 계정을 지운 경우를 처리합니다(서비스별 데이터 삭제는 범위 밖).

- **흐름**: 웹훅 검증 → `DELETION_STORE_DIR/idp-events`에 저장 → 응답 → 백그라운드에서 Keycloak Admin API 처리. 매일 01:00(KST)에 미완료 건을 재시도하고, 받은 지 7일이 지나도 실패하면 최종 실패(`idp_event: final failure` ERROR 로그, 레코드 보존)로 확정합니다.
- **연동 해제·계정 소멸**: `GET /users?idpAlias=&idpUserId=`로 사용자를 찾고, 비밀번호·패스키(`password`, `webauthn-passwordless`) 또는 다른 IdP 연동이 있으면 해당 IdP 연동만 지우고(`DELETE /users/{id}/federated-identity/{alias}`) 세션을 모두 끊습니다(`POST /users/{id}/logout`, notBefore 갱신으로 오프라인 토큰도 무효). 없으면 사용자를 지웁니다(`DELETE /users/{id}`). 삭제 시 user-deletion 확장이 발동해 [탈퇴 후속 처리](#탈퇴-후속-처리)로 이어집니다.
- **fail-closed**: 조회가 하나라도 실패하면 아무것도 바꾸지 않고 재시도합니다. 같은 연동의 사용자가 둘 이상이면 고르지 않고 오류로 남깁니다. 연동만 지울 때는 세션을 먼저 끊고 연동을 지웁니다(중간 실패 후 재시도에서도 둘 다 수행).
- **재가입·재연동 보호**: Keycloak 연동에는 만든 시각이 없어 다음으로 판단합니다.
  - 사용자의 `createdTimestamp`가 이벤트 시각보다 늦으면 재가입으로 보고 건드리지 않습니다. 이벤트 시각은 카카오 `toe`, Apple `event_time`이며 없거나 `iat`보다 크면 `iat`를 씁니다.
  - 카카오: 처리 직전에 [사용자 정보 조회](https://developers.kakao.com/docs/latest/ko/kakaologin/rest-api)(`GET https://kapi.kakao.com/v2/user/me`, 어드민 키, `target_id_type=user_id`)로 현재 연결 상태를 묻습니다. 200(연결됨)이면 재연동으로 보고 건드리지 않고, `-101`·`-103`([에러 코드](https://developers.kakao.com/docs/latest/ko/kakaologin/trouble-shooting))일 때만 진행합니다. 그 밖의 응답은 재시도합니다.
  - Apple: 상태 조회 API가 없어 이벤트 뒤에 시작된 Keycloak 세션(`GET /users/{id}/sessions`의 `start`)이 있으면 재연동으로 봅니다. Apple만으로 로그인하는 사용자의 삭제는 이벤트 뒤 30분 안에만 하고, 그 뒤에는 삭제하지 않고 `manual_review` 최종 실패로 남깁니다.
- **멱등·재전송**: `{alias}:unlink:{IdP 사용자 ID}`, `{alias}:email:{ID}` 키로 사용자·종류별 한 건만 둡니다. 처리한 건은 `status=done`으로 남겨, 같은 이벤트나 더 오래된 이벤트가 다시 와도 무시합니다(최종 실패 건도 더 늦은 이벤트가 오면 새로 처리). 대기 중인 연동 해제와 겹치는 이벤트는 중복으로 보고, 이메일은 더 늦은 이벤트로 바꿉니다. 처리 중에 새 이벤트가 오면 끝난 뒤 바로 한 번 더 처리합니다. 이미 지워진 사용자·연동(404)은 성공으로 봅니다.
- **웹훅 보호**: 본문은 64KiB까지만 읽습니다. 모르는 `kid`로 공개키를 다시 받는 일은 60초에 한 번으로 제한하고, 그 사이 요청은 503(재전송 요청)으로 응답합니다.
- **로그**: IdP 사용자 ID는 마스킹하고, 토큰·시크릿·예외 메시지는 남기지 않습니다.

운영 체크리스트

- [ ] Keycloak `Sandori` realm의 기존 `auth-relay` 클라이언트를 씁니다(없으면 confidential 클라이언트를 만들고 Client authentication·Service accounts roles를 켭니다). Service account roles에 `realm-management`의 `view-users`(조회·연동·자격 증명 목록), `manage-users`(삭제·연동 해제·로그아웃·속성 변경)만 부여하고 `KC_ADMIN_CLIENT_ID`·`KC_ADMIN_CLIENT_SECRET`에 넣습니다.
- [ ] Realm settings → User profile에 `email_deliverable` 속성을 추가(관리자만 보기·수정)하거나 Unmanaged attributes를 "Admin can edit"로 둡니다. 안 하면 Keycloak이 속성을 버려 `attribute_not_saved`로 재시도 후 최종 실패합니다.
- [ ] IdP alias가 `Kakao`·`apple`과 다르면 `KC_KAKAO_IDP_ALIAS`·`KC_APPLE_IDP_ALIAS`를 맞춥니다(대소문자 구분).
- [ ] 카카오 개발자 콘솔(Keycloak 카카오 IdP 앱): [앱] > [웹훅] > [연결 해제 웹훅]에 `https://<도메인>/relay/webhooks/kakao/unlink`, [카카오 로그인] > [계정 상태 변경 웹훅]에 `https://<도메인>/relay/webhooks/kakao/account-status`를 등록하고, 같은 앱의 대표 REST API 키를 `KAKAO_REST_API_KEY`에 넣습니다. `account-purged`(RISC)는 [카카오계정 상태 변경 내역] 동의항목 권한이 있어야 옵니다.
- [ ] Apple Developer: Certificates, Identifiers & Profiles → 앱의 primary App ID → Sign in with Apple → Server-to-Server Notification Endpoint에 `https://<도메인>/relay/webhooks/apple/notifications`를 등록하고, 알림 `aud`가 될 수 있는 App ID(번들 ID)·Services ID를 `APPLE_CLIENT_IDS`에 넣습니다.

---

## 세션 스토리지

- `diskcache.FanoutCache` 기반 state/nonce/code_verifier 저장소
- TTL 자동 만료
- Uvicorn 다중 워커 환경에서도 안전하게 공유 가능

---

## 개발 가이드

1. **코드 스타일**

   - [Ruff](https://docs.astral.sh/ruff/) 사용
     `ruff format`, `ruff check`
2. **Docstring**

   - Google Style + 한국어 설명
3. **로깅**

   - 환경 변수 `DEBUG=true` 시 DEBUG 로그 출력
4. **새 클라이언트 추가**

   - `clients.json`에 등록 후 `offline_access` 스코프를 포함

---

## 트러블슈팅

| 증상                         | 원인 / 해결                                |
| -------------------------- | -------------------------------------- |
| `unknown_client_key`       | `clients.json`에 정의된 키인지 확인             |
| `invalid_or_expired_state` | TTL 만료 혹은 중복 state 사용                  |
| `callback_failed`          | 챗봇 서버 콜백 URL 및 HMAC 검증 확인              |
| `no_offline_refresh_token` | Keycloak 클라이언트의 `offline_access` 설정 누락 |
| `401 invalid_grant`        | offline 토큰 만료, 재로그인 필요                 |

---

## 라이선스

내부 서비스용 예제 코드이며 별도 라이선스 지정 없음.
외부 배포 시 적절한 라이선스를 추가하십시오.
