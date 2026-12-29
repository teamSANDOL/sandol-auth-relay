# Sandol Auth Relay

챗봇처럼 브라우저 로그인 화면을 직접 다룰 수 없는 서비스를 위해 Keycloak 로그인을 대신 처리하는 FastAPI 서버입니다.

## 역할

- 챗봇 서버가 요청한 로그인 링크를 발급합니다.
- 사용자를 Keycloak으로 보내고, 로그인 결과로 받은 토큰을 챗봇 서버에 전달합니다.
- 회원 탈퇴 후속 처리를 합니다. Apple 토큰 폐기, 카카오 연결 해제, 앱 푸시 기기 삭제입니다.
- 카카오·Apple 쪽에서 시작한 연동 해제를 Keycloak에 반영합니다.

다음은 이 서버의 책임이 아닙니다.

- 계정과 인증 정보 관리: Keycloak이 맡습니다.
- 모바일 앱의 로그인: 앱이 Keycloak에 직접 요청합니다.
- 로그인 뒤의 토큰 저장과 갱신: 챗봇 서버가 맡습니다.
- 서비스별 사용자 데이터 삭제: 각 서비스가 맡습니다.

담당자: 미정

## 실행

Python 3.11과 [uv](https://docs.astral.sh/uv/)가 필요합니다.

```bash
uv sync
cp .env.example .env
cp app/config/clients.json.example app/config/clients.json
uv run --env-file .env uvicorn main:app --reload --port 5600
curl http://127.0.0.1:5600/health
```

`.env`는 자동으로 읽히지 않으므로 `--env-file`을 붙입니다. 예시 설정으로도 서버는 뜨고 로그인 링크도 발급됩니다.

실제 로그인까지 확인하려면 접속할 수 있는 Keycloak이 필요합니다. 다음을 바꾸고 다시 실행합니다.

1. `.env`: `BASE_URL=http://127.0.0.1:5600/relay`로 바꾸고, Keycloak client의 secret을 `SANDOL_KAKAO_BOT__SECRETS=<값>`으로 추가합니다.
2. `clients.json`: 쓸 client만 남기고 `server_url`, `realm`, `client_secret` 줄을 지웁니다. `client_id`는 Keycloak의 client ID로, `issuer`는 `<Keycloak 주소>/realms/<realm>`, `redirect_uri`는 `http://127.0.0.1:5600/relay/oidc/callback`으로 바꿉니다. `callback_url_allowlist`에는 결과를 받을 주소를 넣습니다.
3. Keycloak client의 Redirect URI에 위 `redirect_uri`를 등록합니다.

로컬에는 로그인 완료 화면(`/login-complete/`)이 없어, 로그인에 성공해도 마지막 화면은 404입니다.

각 값의 뜻은 [설정](docs/operations.md#설정)에 있습니다.

배포 구성은 [sandol-auth의 배포 문서](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/operations/deploy.md)를 봅니다.

## 테스트와 린트

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

린트와 포맷 검사는 기존 코드에서도 일부 실패합니다. 바꾼 파일에서 새 오류가 없는지 확인합니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [docs/api.md](docs/api.md) | 연동 방법, 오류 코드, 새 client 추가, API 합의 방법 |
| [docs/openapi.json](docs/openapi.json) | 코드에서 뽑은 API 명세 |
| [docs/architecture.md](docs/architecture.md) | 폴더 구성과 처리 흐름 |
| [docs/operations.md](docs/operations.md) | 설정과 운영 확인 목록 |
| [docs/conventions.md](docs/conventions.md) | 새 코드를 둘 곳, 코드 규칙, 따라 할 수 있는 예시 |
| [sandol-auth: 처음 온 사람을 위한 안내](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/onboarding.md) | 전체 그림, 읽는 순서, 첫 작업 |
| [sandol-auth: 인증 흐름](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/auth/flows.md) | 여러 서비스에 걸친 전체 인증 흐름 |
| [sandol-auth: 책임과 접속 경로](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/auth/README.md) | 구성 요소별 책임과 접속 경로 |

챗봇 서버에서 로그인 링크를 요청할 때는 [issue_login_link 요청 서명 규약](docs/api.md#issue_login_link-요청-서명-규약)을 따릅니다.
