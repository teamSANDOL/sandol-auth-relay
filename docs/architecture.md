# 내부 구성과 처리 흐름

여러 서비스에 걸친 전체 인증 흐름은 [sandol-auth 문서](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/auth/flows.md)를 봅니다. API 계약은 [api.md](api.md)에 있습니다.

## 폴더 구성

```text
main.py          앱을 만들고 라우터와 재시도 작업을 등록
app/config/      환경 변수, client 목록(clients.json), 로거
app/routers/     HTTP 요청을 받고 응답하는 곳
app/schemas/     요청 본문의 형식(Pydantic)
app/utils/       그 밖의 모든 처리. 로그인, 탈퇴, 연동 해제의 핵심 기능도 여기에 있음
tests/           app과 같은 모양(tests/routers, tests/utils)
docs/            이 문서들과 API 명세
```

`app/utils/`의 파일은 하는 일에 따라 다음과 같이 나뉩니다.

| 묶음 | 파일 |
| --- | --- |
| 챗봇 로그인 | `clients`, `client_resolver`, `request_signing`, `oidc_helpers`, `security`, `redirects`, `url_validation`, `kc_client` |
| 회원 탈퇴 | `account_deletion`, `account_deletion_followup` |
| 앱 밖 연동 해제 | `kakao_webhook`, `idp_events` |
| 함께 쓰는 것 | `storage`(로그인 세션 저장), `kc_admin`(Keycloak Admin API) |

새 코드를 둘 곳과 이름 규칙은 [conventions.md](conventions.md)에 있습니다.

## 내부 구성

`main.py`가 라우터 세 개를 등록하고, 시작할 때 client 설정을 검증하고, 매일 재시도 작업 두 개를 띄웁니다.

| 라우터(`app/routers/`) | 맡는 일 | 주로 쓰는 모듈(`app/utils/`) |
| --- | --- | --- |
| `auth.py` | 챗봇 로그인 | `request_signing`, `clients`, `redirects`, `oidc_helpers`, `storage`, `security` |
| `account_deletion.py` | 탈퇴 정보 수신 | `account_deletion`(검증·저장), `account_deletion_followup`(후속 처리) |
| `webhook.py` | 카카오·Apple 웹훅 | `kakao_webhook`, `idp_events`(검증·저장·처리) |

탈퇴 후속 처리와 연동 해제 처리는 `kc_admin`으로 Keycloak Admin API를 부릅니다.

## 저장소

DB는 쓰지 않고 로컬 디스크(diskcache)에 저장합니다.

| 저장소 | 위치 | 만료 | 잃어버리면 |
| --- | --- | --- | --- |
| 로그인 세션, 서명 nonce | `SESSION_CACHE_DIR`(기본 `.cache/sessions`) | 세션은 `STATE_TTL_SECONDS`, nonce는 허용 시간 오차의 2배 | 진행 중인 로그인이 실패합니다. 링크를 다시 열면 됩니다 |
| 탈퇴 기록 | `DELETION_STORE_DIR`(기본 `.cache/deletions`) | 없음. 처리에 성공하면 지웁니다 | 끝나지 않은 탈퇴 후속 처리를 다시 할 수 없습니다. 사용자는 이미 Keycloak에서 지워진 상태입니다 |
| 앱 밖 이벤트 | `DELETION_STORE_DIR/idp-events` | 없음 | 처리하지 못한 이벤트가 사라집니다. 성공 응답을 이미 보냈으므로 다시 오지 않을 수 있습니다 |

탈퇴 기록과 앱 밖 이벤트는 컨테이너를 다시 만들어도 남는 볼륨에 둡니다.

## 프로세스 하나 전제

같은 건을 동시에 처리하지 않게 막는 잠금이 메모리에 있습니다. 재시도 작업도 프로세스마다 뜹니다. uvicorn 워커와 relay 인스턴스는 **하나만** 실행합니다.

## 챗봇 로그인

**시작 조건**: 챗봇 서버가 `POST /issue_login_link`를 부릅니다.

**처리**

1. 요청 서명, client, `callback_url`, `redirect_after`를 확인합니다.
2. 요청 값을 담은 서명 토큰(LIT)을 만들어 `<BASE_URL>/login/<LIT>` 링크를 돌려줍니다. 로그인 세션은 아직 만들지 않습니다.
3. 사용자가 링크를 열면 `state`, `nonce`, PKCE 값을 만들어 세션에 저장하고 Keycloak 로그인 화면으로 보냅니다.
4. Keycloak이 `/oidc/callback`으로 돌려보내면 세션을 꺼냅니다. 같은 `state`는 한 번만 쓸 수 있습니다.
5. `code`를 토큰으로 바꾸고 챗봇 서버의 `callback_url`로 [전달](api.md#챗봇-콜백)합니다.

**결과**: 챗봇 서버가 토큰을 받고, 사용자는 `redirect_after`나 `/login-complete/`로 이동합니다. relay는 토큰을 저장하지 않습니다.

**중요한 예외**

- 4단계 뒤에 실패하면 세션이 이미 없으므로 이어서 처리할 수 없습니다. 로그인 링크를 다시 열어야 합니다. 링크가 만료됐으면 새로 받습니다.
- 챗봇 콜백이 실패하면 토큰은 전달되지 않고, 사용자는 오류 JSON을 봅니다.
- 오류 코드는 [api.md](api.md#로그인-오류-코드)에 있습니다.

## 탈퇴 후속 처리

**시작 조건**: Keycloak 확장이 계정을 삭제하기 직전에 [탈퇴 정보](api.md#탈퇴-정보-수신)를 보냅니다. relay가 `202`를 돌려주어야 삭제가 진행됩니다.

**처리**

1. 암호문을 검증하고 그대로 저장한 뒤 `202`로 응답합니다.
2. 3초 뒤 Admin API로 사용자가 실제로 지워졌는지 확인합니다.
3. `HANDOL_BFF_INTERNAL_URL`이 있으면 앱 푸시 기기를 먼저 지웁니다. 모든 탈퇴 사용자가 대상입니다.
4. 암호문을 풀어 연동 계정 중 `apple`은 토큰을 폐기하고 `kakao`는 연결을 해제합니다. 다른 provider는 경고 로그만 남깁니다.
5. 일시 오류는 매일 01:00(KST)에 다시 시도합니다. 그 시각에 relay가 꺼져 있으면 다음 날 01:00에 시도합니다. 끝난 provider는 다시 부르지 않습니다.

**결과**: 모두 성공하거나 처리할 것이 없으면 기록을 지웁니다. 최종 실패가 있으면 암호문과 함께 기록을 남기고 ERROR 로그를 씁니다. 실패 기록의 보존 기한과 실패 알림은 정해지지 않았습니다.

**판정표**

| 대상 | 성공 | 바로 최종 실패 | 재시도 |
| --- | --- | --- | --- |
| Apple | `200`, `invalid_grant`(이미 무효) | `refresh_token`이나 `client_id` 없음 | 네트워크 오류, 그 밖의 오류 응답, Apple 설정 누락, 키 파일 오류 |
| 카카오 | `200`, `-101`(이미 연결 안 됨) | 회원번호 없음, `-2`, `-103` | 네트워크 오류, 그 밖의 코드, 어드민 키 없음 |
| 앱 푸시 기기 | `2xx` | 없음 | 네트워크 오류, 그 밖의 응답, `HANDOL_BFF_HMAC_SECRET` 없음 |

사용자 확인 실패, 복호화 실패, 예상하지 못한 예외도 재시도합니다. 받은 지 7일이 지나도 재시도 상태면 최종 실패로 바꿉니다.

**중요한 예외**

- 7일이 지나도 사용자가 Keycloak에 남아 있으면 삭제가 롤백된 것으로 보고 기록을 지웁니다.
- 탈퇴 정보의 `realm`이 `KC_ADMIN_REALM`과 다르면 처리하지 못합니다.
- 같은 사용자의 새 요청이 오면 기록을 바꾸고 처음부터 처리합니다. 더 오래된 요청은 무시합니다.

**키 교체 조건**

- relay와 Keycloak은 키 ID(`kid`) 하나만 씁니다. 두 쪽의 `SANDOL_DELETION_KEY_ID`와 `SANDOL_DELETION_KEY`를 동시에 바꿔야 합니다. 어긋나면 탈퇴 자체가 막힙니다.
- 저장된 기록은 옛 키로 암호화되어 있습니다. **남은 기록이 없을 때** 바꿉니다.

## 앱 밖 연동 해제 처리

**시작 조건**: 사용자가 카카오·Apple 쪽에서 연결을 끊거나 계정을 지우거나, Apple 이메일 전달을 끄고 켭니다. 해당 제공자가 [웹훅](api.md#웹훅)을 보냅니다.

**처리**

1. 웹훅을 검증해 이벤트를 저장하고 응답합니다.
2. 백그라운드에서 연동된 Keycloak 사용자를 찾습니다.
3. 연동 해제·계정 삭제는 다음과 같이 처리합니다.
   - 비밀번호, 패스키, 다른 IdP 중 하나가 있으면 세션을 모두 끊고 해당 연동만 지웁니다.
   - 없으면 사용자를 지웁니다. 이때 [탈퇴 후속 처리](#탈퇴-후속-처리)가 이어집니다.
4. Apple 이메일 전달을 끄면 사용자 속성 `email_deliverable=false`를 넣고, 켜면 속성을 지웁니다.

**결과**: 처리한 이벤트는 완료 상태로 남겨, 같거나 더 오래된 이벤트가 다시 오면 무시합니다.

**중요한 예외**

- 조회가 하나라도 실패하면 아무것도 바꾸지 않고 탈퇴 후속 처리와 같은 시각에 다시 시도합니다. 받은 지 7일이 지나도 실패하면 최종 실패로 남깁니다.
- 연동된 사용자가 둘 이상이면 고르지 않고 오류로 남깁니다.
- 연동 해제·계정 삭제 이벤트는 재가입·재연동한 사용자를 건드리지 않습니다.
  - 이벤트보다 뒤에 만든 사용자는 재가입으로 봅니다.
  - 카카오는 지금 연결되어 있는지 카카오에 묻습니다.
  - Apple은 조회 API가 없어, 이벤트 뒤에 시작한 Keycloak 세션이 있으면 재연동으로 봅니다.
- Apple로만 로그인하는 사용자는 이벤트 뒤 30분 안에만 지웁니다. 그 뒤에는 지우지 않고 수동 확인 대상(`manual_review`)으로 남깁니다.
- 카카오 연결 해제 웹훅은 저장에 실패해도 카카오가 다시 보내지 않습니다. 계정 상태 변경 웹훅도 함께 등록하면 보완됩니다.
