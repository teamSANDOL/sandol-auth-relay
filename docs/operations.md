# 설정과 운영

배포 절차는 [sandol-auth의 배포 문서](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/operations/deploy.md)를 봅니다.

## 설정

환경변수 목록은 [.env.example](../.env.example)에 있습니다. client마다 이름이 달라지는 값은 [시크릿 주입](#시크릿-주입)에 있습니다. 여기서는 그 설명만으로 부족한 것을 적습니다.

### 다른 서비스와 같아야 하는 값

| 환경변수 | 같아야 하는 값 |
| --- | --- |
| `RELAY_TO_CHATBOT_HMAC_SECRET` | 콜백을 받는 서비스의 검증 비밀(kakao-bot은 `RELAY_CLIENT_SECRETS`) |
| `<CLIENT>__ISSUE_LINK_SECRET` | 호출하는 서비스의 요청 서명 비밀(kakao-bot은 `RELAY_ISSUE_LINK_SECRET`) |
| `<CLIENT>__SECRETS` | Keycloak client의 secret |
| `SANDOL_DELETION_KEY_ID`, `SANDOL_DELETION_KEY` | Keycloak 컨테이너의 같은 이름 값. 키는 32바이트를 표준 Base64로 적습니다(`openssl rand -base64 32`). 바꾸기 전에 [키 교체 조건](architecture.md#탈퇴-후속-처리)을 봅니다 |
| `KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY` | Keycloak 카카오 IdP가 쓰는 카카오 앱의 대표 어드민 키 |
| `KC_ADMIN_REALM` | 사용자가 있는 Keycloak realm |
| `HANDOL_BFF_HMAC_SECRET` | handol-bff의 `RELAY_CLIENT_SECRETS` |

kakao-bot의 `RELAY_CLIENT_SECRETS`는 relay의 `<CLIENT>__SECRETS`와 다른 값입니다.

예시 파일의 realm `Sandori`는 옛 값입니다. 운영에서는 `KC_ADMIN_REALM`과 `clients.json`의 `issuer`·`realm`에 [운영 값](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/auth/README.md#issuer)을 넣습니다.

### 비우면 생기는 일

| 환경변수 | 결과 |
| --- | --- |
| `JWT_SECRET`, `RELAY_TO_CHATBOT_HMAC_SECRET` | 운영에서는 반드시 비어 있지 않은 값을 직접 설정합니다. 예시와 코드의 기본값은 개발용입니다 |
| `<CLIENT>__SECRETS` | `clients.json`에도 `client_secret`이 없으면 시작에 실패합니다 |
| `<CLIENT>__ISSUE_LINK_SECRET` | `enforce`에서 그 client의 로그인 링크 요청이 `401` |
| `SANDOL_DELETION_KEY` | 탈퇴 정보 수신이 `503`. Keycloak에서 탈퇴가 되지 않습니다 |
| `KC_ADMIN_CLIENT_ID`, `KC_ADMIN_CLIENT_SECRET` | 탈퇴 후속 처리와 연동 해제 처리가 재시도 끝에 실패 |
| `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_PRIVATE_KEY_PATH` | Apple 토큰 폐기가 재시도 끝에 실패 |
| `KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY` | 카카오 연결 해제가 재시도 끝에 실패하고, 연결 해제 웹훅을 처리하지 않습니다. 계정 상태 웹훅은 `202`로 받지만 연동을 해제하지 못합니다 |
| `KAKAO_REST_API_KEY` | 카카오 계정 상태 웹훅이 `503` |
| `APPLE_CLIENT_IDS` | Apple 서버 알림이 `503` |
| `HANDOL_BFF_INTERNAL_URL` | 앱 푸시 기기 삭제를 건너뜁니다 |
| `HANDOL_BFF_HMAC_SECRET` | 주소만 있고 비어 있으면 앱 푸시 기기 삭제가 재시도 끝에 실패 |

### 주의할 값

- `BASE_URL`: 사용자가 접속하는 relay 주소이며 `/relay`까지 넣습니다. 로그인 링크와 `clients.json`의 `{BASE_URL}`에 쓰입니다.
- `KAKAO_WEBHOOK_ALLOWED_ADMIN_KEYS`: 비워도 됩니다. 값을 넣으면 대표 어드민 키도 이 목록에 있어야 합니다.
- `STATE_TTL_SECONDS`: 로그인 링크와 로그인 세션의 유효 시간에 함께 쓰입니다.
- `REDIRECT_ALLOWLIST`: 코드에서 쓰지 않습니다. 허용 경로는 `clients.json`에 적습니다.
- `SESSION_CACHE_DIR`: `.env.example`에 없습니다. 로그인 세션 저장 위치입니다.

### sandol-auth compose가 덮어쓰는 값

다음 값은 compose 설정이 relay의 `.env`보다 우선합니다.

| 환경변수 | 값 |
| --- | --- |
| `ISSUE_LINK_AUTH_MODE` | `enforce` |
| `DELETION_STORE_DIR` | `/app/data/deletions`(호스트 볼륨) |
| `APPLE_PRIVATE_KEY_PATH` | `/app/secrets/apple/AuthKey.p8`(호스트의 키를 마운트) |
| `KC_ADMIN_URL` | `http://keycloak:8080/auth` |
| `KC_ADMIN_REALM` | sandol-auth의 `KC_REALM` |

이 레포의 `docker-compose.yml`은 포트를 열지 않고 `.env`를 넣지 않습니다.

### clients.json

`app/config/clients.json`은 비밀을 담을 수 있어 커밋하지 않습니다. [예시 파일](../app/config/clients.json.example)을 복사해 만들고, 쓰지 않는 client 항목은 지웁니다.

| 필드 | 내용 |
| --- | --- |
| `issuer`, `client_id`, `redirect_uri` | 필수. `issuer`는 `<Keycloak 주소>/realms/<realm>`, `redirect_uri`는 `<BASE_URL>/oidc/callback` |
| `server_url`, `realm` | 생략하면 `issuer`에서 구합니다 |
| `callback_url_allowlist` | 필수. 전체 URL 목록 |
| `redirect_after_allowlist` | 허용할 상대 경로의 앞부분. 비우면 `redirect_after`를 모두 거부합니다 |

설정 오류가 있으면 시작에 실패합니다. 다만 파일이 없거나 JSON 문법이 틀리면 client가 없는 상태로 **시작하므로** 로그를 확인합니다.

### 시크릿 주입

`<CLIENT>`는 client_key를 대문자로 바꾸고 영문·숫자·`_`가 아닌 문자를 `_`로 바꾼 값입니다(연속이면 하나로 합침). 예를 들어 `sandol-kakao-bot`은 `SANDOL_KAKAO_BOT`입니다.

| 값 | 환경변수 |
| --- | --- |
| Keycloak client secret | `<CLIENT>__SECRETS`. 없으면 client_key를 그대로 쓴 `<client_key>__secrets`를 읽습니다 |
| 요청 서명 비밀 | `<CLIENT>__ISSUE_LINK_SECRET` |

`clients.json`에 `client_secret`이나 `issue_link_secret`이 있으면 그 값이 우선합니다. 예시 파일의 `client_secret` 자리표시자는 지워야 환경변수를 읽습니다.

## 운영 확인 목록

### Keycloak

- [ ] 로그인용 client: [새 client 추가](api.md#새-client-추가)의 1번 설정
- [ ] Admin API용 client(`KC_ADMIN_CLIENT_ID`): Client authentication과 Service accounts roles를 켜고, `realm-management`의 `view-users`, `manage-users`만 부여
- [ ] 사용자 속성 `email_deliverable`을 User profile에 추가(관리자만 보기·수정)하거나 Unmanaged attributes를 "Admin can edit"로 설정
- [ ] IdP alias가 `Kakao`, `apple`과 다르면 `KC_KAKAO_IDP_ALIAS`, `KC_APPLE_IDP_ALIAS` 설정(대소문자 구분). 이 값은 연동 해제에만 쓰입니다. 탈퇴 후속 처리는 이름이 `kakao`, `apple`인 IdP만 처리합니다(대소문자 무시)

### 카카오 개발자 콘솔

Keycloak 카카오 IdP가 쓰는 앱에서 설정합니다. 다른 앱의 어드민 키를 넣으면 연결이 끊기지 않았는데도 성공(`-101`)으로 처리될 수 있습니다.

- [ ] 연결 해제 웹훅: `https://<도메인>/relay/webhooks/kakao/unlink`
- [ ] 계정 상태 변경 웹훅: `https://<도메인>/relay/webhooks/kakao/account-status`
- [ ] 같은 앱의 대표 REST API 키를 `KAKAO_REST_API_KEY`에 설정
- [ ] `account-purged` 이벤트를 받으려면 카카오계정 상태 변경 내역 동의항목 권한 확인

### Apple Developer

- [ ] primary App ID의 Sign in with Apple에서 Server-to-Server Notification Endpoint 등록: `https://<도메인>/relay/webhooks/apple/notifications`
- [ ] 알림의 `aud`가 될 App ID·Services ID를 `APPLE_CLIENT_IDS`에 설정
- [ ] Sign in with Apple 키(.p8)를 배치하고 `APPLE_TEAM_ID`, `APPLE_KEY_ID` 설정

### 저장소와 handol-bff

- [ ] `DELETION_STORE_DIR`이 볼륨에 있는지 확인
- [ ] handol-bff를 쓰면 `HANDOL_BFF_INTERNAL_URL`(`/bff` 포함)과 `HANDOL_BFF_HMAC_SECRET` 설정. relay 컨테이너에서 그 주소에 접속되는지 확인
- [ ] 설정 뒤 첫 탈퇴에서 `provider=handol_bff, result=success` 로그 확인. 계속 실패하면 7일 뒤 그 탈퇴 기록 전체가 최종 실패로 남습니다

### 로그에서 볼 것

| 로그 | 의미 |
| --- | --- |
| `account_deletion: final failure` | 탈퇴 후속 처리 최종 실패. 수동 조치가 필요합니다 |
| `idp_event: final failure` | 연동 해제 처리 최종 실패. `manual_review` 포함 |
| `account_deletion: will retry`, `idp_event: will retry` | 다음 재시도를 기다립니다. 오류 코드를 확인합니다 |
| `account_deletion: treated as already done` | 이미 해제된 것으로 보고 성공 처리. 많으면 키와 앱 설정을 확인합니다 |
| `account_deletion: deletion rolled back` | 삭제되지 않은 탈퇴 기록을 버렸습니다 |
| `kakao_unlink_webhook:`의 `invalid admin key`, `missing required payload fields`, `app_id mismatch`, `unexpected error` | 웹훅을 처리하지 못했습니다(응답은 `200`) |
| `issue_login_link auth rejected`, `auth failed (warn mode` | 요청 서명 실패. `reason`의 뜻은 아래 표에 있습니다 |
| `oidc_callback: callback` | 챗봇 콜백 실패 |
| `clients.json not found`, `clients.json parsing failed` | client 설정을 읽지 못했습니다 |

서명 실패의 `reason`:

| 값 | 의미 |
| --- | --- |
| `missing_headers` | 서명 헤더가 빠짐 |
| `bad_timestamp`, `timestamp_skew` | 시각 형식이 틀림, 허용 시간을 벗어남(서버 시계 확인) |
| `bad_nonce`, `nonce_reused` | nonce 형식이 틀림, 이미 쓴 nonce |
| `unknown_client`, `no_client_secret` | 등록되지 않은 client, 요청 서명 비밀이 없음 |
| `bad_signature` | 비밀이나 서명한 내용이 다름 |
| `client_mismatch` | 헤더와 본문의 client_key가 다름 |

`DEBUG=true`면 DEBUG 로그도 출력합니다.
