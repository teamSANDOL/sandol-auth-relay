# API

[openapi.json](openapi.json)은 코드에서 뽑은 명세입니다. 경로, 경로·쿼리 파라미터, `/issue_login_link`의 요청·응답 본문은 명세를 봅니다. 다음은 아직 명세에 없거나 실제와 다르므로 이 문서를 따릅니다.

- 성공 상태 코드: 명세는 모두 `200`이지만 `/login/{lit}`과 `/oidc/callback`은 `302`, 탈퇴 정보 수신과 카카오 계정 상태는 `202`입니다.
- 서명 헤더, 오류 응답, 탈퇴 정보와 웹훅의 본문, 챗봇 콜백

처리 순서는 [architecture.md](architecture.md)에 있습니다.

경로는 relay 기준입니다. 게이트웨이를 거치면 앞에 `/relay`가 붙습니다.

| API | 부르는 쪽 | 쓰는 상황 |
| --- | --- | --- |
| `POST /issue_login_link` | 챗봇 서버 | 사용자에게 보낼 로그인 링크가 필요할 때 |
| `GET /login/{lit}` | 사용자 브라우저 | 로그인 링크를 열 때. `lit`은 로그인 요청 값을 담은 서명 토큰입니다 |
| `GET /oidc/callback` | Keycloak(브라우저 경유) | 로그인을 마쳤을 때 |
| `POST /internal/account-deletions` | Keycloak 확장 | 계정을 삭제하기 직전 |
| `GET/POST /webhooks/kakao/unlink` | 카카오 | 카카오에서 연결을 끊었을 때 |
| `POST /webhooks/kakao/account-status` | 카카오 | 카카오 계정 상태가 바뀌었을 때 |
| `POST /webhooks/apple/notifications` | Apple | Apple 계정 상태가 바뀌었을 때 |

## 로그인 링크 요청

`client_key`는 [clients.json](operations.md#clientsjson)에 등록한 키입니다.

- `callback_url`은 `callback_url_allowlist`의 값과 **완전히 같아야** 합니다. 앞부분만 같으면 거부합니다. 호스트 대소문자, 기본 포트, 빈 경로 차이는 같게 봅니다.
- `redirect_after`는 선택 값입니다. `/`로 시작하는 **상대 경로**만 쓸 수 있고, `redirect_after_allowlist`의 값 중 하나로 **시작해야** 합니다. 전체 URL과 `//`로 시작하는 값은 거부합니다.
- `redirect_after`가 없으면 로그인 뒤 `/login-complete/`로 이동합니다.
- 링크의 유효 시간은 응답의 `expires_in`(초)입니다.

## issue_login_link 요청 서명 규약

| 헤더 | 값 |
| --- | --- |
| `X-Relay-Client-Key` | 호출자의 client_key. 본문의 `client_key`와 같아야 합니다 |
| `X-Relay-Timestamp` | epoch 초. relay 시각과의 차이가 `ISSUE_LINK_AUTH_SKEW_SECONDS`(기본 300초) 이내 |
| `X-Relay-Nonce` | 요청마다 새 값. `[A-Za-z0-9_-]{16,128}` |
| `X-Relay-Request-Signature` | 아래 문자열의 HMAC-SHA256, base64url(패딩 제거) |

서명할 문자열은 다음 값을 줄바꿈(`\n`)으로 잇습니다. 끝에는 줄바꿈이 없습니다.

```text
SANDOL-RELAY-HMAC-V1
POST
/issue_login_link
<X-Relay-Timestamp>
<X-Relay-Nonce>
<X-Relay-Client-Key>
<요청 본문 바이트의 SHA-256 hex(소문자)>
```

- 경로에는 `/relay`를 넣지 않습니다. 게이트웨이를 거치든 직접 부르든 같습니다.
- 서명한 바이트를 그대로 보냅니다. JSON을 다시 직렬화하면 서명이 달라집니다.
- 비밀은 client마다 다릅니다. [이름 규칙](operations.md#시크릿-주입)을 따릅니다. Keycloak의 client secret과는 다른 값입니다.
- 검증 실패는 `401 {"detail": "unauthorized"}`입니다. 이유는 relay 로그에만 남습니다.

`ISSUE_LINK_AUTH_MODE`가 `enforce`이면 실패를 거부합니다. `warn`(코드 기본값)이면 경고 로그만 남기고 통과시키며, `off`면 검사하지 않습니다.

## 챗봇 콜백

로그인이 끝나면 relay가 `callback_url`로 JSON을 POST합니다. 이 요청은 openapi.json에 없습니다.

| 필드 | 내용 |
| --- | --- |
| `issuer` | client의 `issuer` 설정값 |
| `aud` | Keycloak client ID |
| `client_key` | 로그인 링크를 요청한 client_key |
| `chatbot_user_id` | 로그인 링크 요청에 넣은 값 |
| `relay_access_token` | Access token |
| `offline_refresh_token` | Offline refresh token |
| `expires_in` | Keycloak 응답 값(초). 없으면 `null` |
| `refresh_expires_in` | Keycloak 응답 값(초). 없으면 `null` |
| `ts` | 보낸 시각(epoch 초) |
| `nonce` | 요청마다 새 값 |

서명은 헤더 `X-Relay-Signature`에 있습니다. 본문 전체를 다음 형태의 JSON으로 만들어 `RELAY_TO_CHATBOT_HMAC_SECRET`으로 HMAC-SHA256한 값입니다(base64url, 패딩 제거).

- 키를 정렬합니다.
- 구분자는 `,`와 `:`이고 공백이 없습니다.
- 비ASCII 문자를 escape하지 않고 UTF-8로 인코딩합니다.
- 값이 `null`인 필드도 포함합니다.

받는 쪽은 다음을 모두 확인합니다.

1. 서명이 맞는지(상수 시간 비교)
2. `ts`가 허용 시간 안인지. 허용 시간은 받는 쪽이 정합니다(kakao-bot 기본 300초)
3. `nonce`를 처음 받는지
4. `issuer`, `aud`, `client_key`가 자기 설정과 같은지

성공하면 `CHATBOT_CALLBACK_TIMEOUT_SECONDS`(기본 8초) 안에 2xx로 응답합니다. relay는 다시 보내지 않고, 리다이렉트를 따라가지 않습니다. 실패하면 사용자는 로그인 링크를 다시 열어야 합니다. 링크가 만료됐으면 새로 받습니다.

토큰의 저장과 갱신은 받는 쪽이 맡습니다. 갱신 응답에 새 refresh token이 있으면 저장한 값을 바꾸고, `invalid_grant`가 오면 다시 로그인하게 합니다. Keycloak의 Offline Session Idle 기간 안에 한 번도 갱신하지 않으면 토큰을 쓸 수 없게 됩니다.

## 로그인 오류 코드

`/oidc/callback`의 콜백 실패만 `{"error": "<코드>"}` 형식이고, 나머지는 `{"detail": "<코드>"}`입니다.

| API | 상태 | 코드 | 원인 |
| --- | --- | --- | --- |
| `/issue_login_link` | 401 | `unauthorized` | 서명 검증 실패(`enforce`) |
| | 400 | `callback_url_not_allowed` | 허용 목록에 없는 `callback_url` |
| | 400 | `redirect_after_not_allowed` | 허용되지 않은 `redirect_after` |
| | 422 | (필드 오류 목록) | 요청 형식 오류 |
| | 500 | (본문은 JSON이 아님) | 등록되지 않은 `client_key`(`off`·`warn`) |
| `/login/{lit}` | 400 | `invalid_or_expired_link` | 만료되었거나 잘못된 링크 |
| | 400 | `missing_required_claims` | 링크에 필요한 값이 없음 |
| | 500 | (본문은 JSON이 아님) | Keycloak에 접속하지 못함 |
| `/oidc/callback` | 422 | (필드 오류 목록) | `code`나 `state`가 없음. Keycloak이 오류로 돌려보낸 경우 포함 |
| | 400 | `invalid_or_expired_state` | 로그인 시간이 지났거나 이미 처리한 요청 |
| | 502 | `token_exchange_failed` | Keycloak 토큰 교환 실패 |
| | 502 | `no_access_token`, `no_offline_refresh_token` | 토큰이 빠진 응답. `offline_access` 설정을 확인합니다 |
| | 502 | `callback_timeout` | 챗봇 서버가 제때 응답하지 않음 |
| | 502 | `callback_invalid_status` | 챗봇 서버가 2xx가 아닌 응답을 함 |
| | 502 | `callback_request_error` | 챗봇 서버에 연결하지 못함 |

## 탈퇴 정보 수신

`POST /internal/account-deletions`는 내부망 전용입니다. `X-Forwarded-For`나 `X-Real-IP` 헤더가 있으면 게이트웨이를 거친 요청으로 보고 `404`를 냅니다.

본문은 AES-256-GCM 암호문입니다. 키는 Keycloak과 공유합니다.

```json
{"kid": "v1", "iv": "<base64, 12바이트>", "ciphertext": "<base64, 인증 태그 포함>"}
```

추가 인증 데이터(AAD)는 쓰지 않습니다. 복호화한 JSON에는 다음 값이 있습니다.

| 필드 | 내용 |
| --- | --- |
| `event_id`, `realm`, `user_id` | 필수 문자열 |
| `occurred_at` | 필수. 시간대가 있는 ISO 8601. 받는 시각 기준 5분 전부터 1분 뒤까지 |
| `identities` | 연동 계정 목록. 항목의 `provider`, `provider_user_id`, `refresh_token`, `client_id`를 씁니다 |
| `email` | 들어 있지만 relay는 쓰지 않습니다 |

| 상황 | 응답 |
| --- | --- |
| 저장 성공 | `202 {"event_id": ...}`. Keycloak은 기본 5초까지 기다립니다 |
| 게이트웨이를 거친 요청 | `404` |
| relay에 키가 없거나 형식이 틀림 | `503` |
| 본문 형식, `kid`, 필수 값, `occurred_at` 오류 | `400` |
| 복호화 실패 | `401` |
| 저장 실패 | `500` |

## 웹훅

웹훅의 본문은 openapi.json에 없습니다. 형식은 [카카오 문서](https://developers.kakao.com/docs/latest/ko/kakaologin/callback)와 [Apple 문서](https://developer.apple.com/documentation/signinwithapple/processing-changes-for-sign-in-with-apple-accounts)를 따릅니다.

### 카카오 연결 해제 `GET/POST /webhooks/kakao/unlink`

- 인증: `Authorization: KakaoAK <대표 어드민 키>`
- 값: `app_id`, `user_id`, `referrer_type`(쿼리 또는 form). `KAKAO_BOT_APP_ID`를 설정했는데 `app_id`가 다르면 무시합니다.
- 응답: 인증 실패, 값 누락, 저장 실패를 포함해 **항상 `200`**입니다. 결과는 로그로 확인합니다.

### 카카오 계정 상태 `POST /webhooks/kakao/account-status`

- 본문: SET(Security Event Token, 계정 상태 변경을 알리는 서명된 JWT) 문자열, 64KiB 이하
- 인증: 헤더 `typ=secevent+jwt`, 카카오 공개키의 RS256 서명, `iss`, `aud`(`KAKAO_REST_API_KEY`). `KAKAO_BOT_APP_ID`를 설정하면 `app_id`도 확인합니다.
- 처리하는 이벤트: `user-unlinked`, `account-purged`. 그 밖의 이벤트는 `202`만 응답합니다.

| 상황 | 응답 |
| --- | --- |
| 성공 | `202`, 본문 없음 |
| 검증 실패 | `400 {"err": ..., "description": ...}`. `err`는 `invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience` 중 하나 |
| 공개키 조회 실패, 설정 누락, 저장 실패 | `503` |

### Apple 서버 알림 `POST /webhooks/apple/notifications`

- 본문: `{"payload": "<JWT>"}`, 64KiB 이하
- 인증: Apple 공개키의 RS256 서명, `iss`, `aud`(`APPLE_CLIENT_IDS` 중 하나)
- 처리하는 type: `consent-revoked`, `account-deleted`, `email-disabled`, `email-enabled`

| 상황 | 응답(본문 없음) |
| --- | --- |
| 성공 | `200` |
| 검증 실패 | `400` |
| 공개키 조회 실패, 설정 누락, 저장 실패 | `503` |

## 앱 푸시 기기 삭제 요청

회원 탈퇴 때 relay가 handol-bff에 보내는 요청입니다. openapi.json에 없습니다.

- 요청: `DELETE {HANDOL_BFF_INTERNAL_URL}/internal/users/{user_id}`
- `X-Relay-Timestamp`: epoch 초
- `X-Relay-Signature`: `{"aud":"bff","method":"DELETE","sub":"<user_id>","ts":<epoch 초>}`를 [챗봇 콜백](#챗봇-콜백)과 같은 형태의 JSON으로 만들어 `HANDOL_BFF_HMAC_SECRET`으로 서명한 값
- `2xx`만 성공으로 봅니다.

## 새 client 추가

1. Keycloak에 client를 만듭니다. Client authentication과 Standard flow를 켜고, Redirect URI에 `<BASE_URL>/oidc/callback`을 등록하고, `offline_access` scope를 추가합니다.
2. [clients.json](operations.md#clientsjson)에 항목을 추가합니다.
3. [시크릿](operations.md#시크릿-주입) 두 개(Keycloak client secret, 요청 서명 비밀)를 환경변수로 넣습니다.
4. 호출하는 서비스에 요청 서명 비밀과 `RELAY_TO_CHATBOT_HMAC_SECRET`을 전달하고, [요청 서명](#issue_login_link-요청-서명-규약)과 [콜백 확인](#챗봇-콜백)을 구현합니다.
5. relay를 다시 시작합니다. `clients.json`은 시작할 때만 읽습니다.

## API 합의와 병렬 개발

API를 바꿀 때는 구현을 끝내기 전에 명세부터 맞춥니다.

1. 작업 브랜치에서 경로와 스키마를 먼저 정의합니다.
2. 명세를 뽑아 연동하는 쪽에 공유합니다. 공유할 곳은 아직 정하지 않았습니다.
3. 연동하는 쪽은 목업으로 개발을 시작합니다.
4. 합의가 끝나면 양쪽이 병렬로 개발합니다.
5. 기능이 바뀌면 같은 변경에서 명세와 문서도 고칩니다.

명세를 뽑습니다. 서버를 띄우지 않아도 됩니다. `PYTHONHASHSEED=0`이 없으면 카카오 연결 해제 웹훅의 `operationId`가 실행마다 달라집니다.

```bash
PYTHONHASHSEED=0 uv run python -W ignore -c 'import json; from main import app; print(json.dumps(app.openapi(), ensure_ascii=False, indent=2))' > docs/openapi.json
```

목업을 띄웁니다. Node.js가 필요합니다. 목업 주소에는 `/relay`를 붙이지 않습니다. 목업은 서명을 검증하지 않고, 콜백도 보내지 않습니다.

```bash
npx @stoplight/prism-cli@5 mock docs/openapi.json
curl -X POST http://127.0.0.1:4010/issue_login_link \
  -H 'Content-Type: application/json' \
  -d '{"chatbot_user_id":"u1","client_key":"sandol-kakao-bot","callback_url":"https://example.com/kakao-bot/users/callback"}'
```

명세는 세 가지를 구분합니다.

| 구분 | 위치 | 의미 |
| --- | --- | --- |
| 초안 | 작업 브랜치의 `docs/openapi.json` | 합의 중인 명세. 바뀔 수 있습니다 |
| main | main의 `docs/openapi.json` | 코드에서 뽑은 명세. 배포된 서버와 다를 수 있습니다 |
| 배포된 명세 | 실행 중인 서버의 `/openapi.json` | 지금 동작하는 명세. 게이트웨이의 공개 경로로는 볼 수 없습니다 |
