# 코드 규칙

새 코드를 어디에, 어떻게 쓰는지 설명합니다. 처음이라면 [새 API를 추가하는 예](#예시-새-api-추가)부터 봅니다. 팀이 아직 정하지 않은 것은 [제안](#제안-예시안)에 따로 적었고, 나머지는 지금 코드와 도구 설정에서 확인되는 규칙입니다.

## 새 코드를 둘 곳

| 추가하는 것 | 둘 곳 |
| --- | --- |
| 새 API 경로 | `app/routers/`. `app/routers/__init__.py`에서 내보내고 `main.py`에서 등록합니다 |
| 요청 본문의 형식 | `app/schemas/` |
| 환경 변수 | `app/config/config.py`와 `.env.example`, [설정 문서](operations.md#설정) |
| 그 밖의 처리 | `app/utils/`의 [묶음](architecture.md#폴더-구성)에 맞는 파일 |
| 테스트 | `tests/`에서 같은 위치의 `test_<이름>.py` |

라우터는 요청을 받고 응답하는 일을 맡고, 검증, 저장, 외부 호출은 `app/utils/`의 함수를 부릅니다.

## 도구가 검사하는 것

설정은 `pyproject.toml`에 있습니다.

- Python 3.11
- 포맷: `ruff format`. 큰따옴표, 공백 4칸, 한 줄 88자. 긴 줄은 린트 오류로 보지 않습니다(`E501` 제외)
- 린트: `ruff check`. 이름, docstring, 흔한 실수, 보안 검사를 포함합니다
- docstring: Google 방식. 테스트에는 필요 없습니다

기존 코드의 일부는 린트와 포맷 검사를 통과하지 못합니다. 바꾼 파일에서 새 오류를 만들지 않습니다.

## 코드에서 지키고 있는 것

- 함수의 인자와 반환값에 타입을 적습니다.
- 로그에 토큰, 비밀값, 이메일을 남기지 않습니다.
- 라우터가 `async`이면 오래 걸리는 동기 함수는 `run_in_threadpool`로 부릅니다. Keycloak을 부르는 일부 기존 코드는 아직 그렇지 않습니다([이슈 #9](https://github.com/teamSANDOL/sandol-auth-relay/issues/9)).
- 커밋 제목은 `<종류>: <내용> (TASK-번호)`입니다. 종류는 `feat`, `fix`, `docs`, `chore` 등입니다.

## 예시: 새 API 추가

client에 허용된 이동 경로인지 알려 주는 API를 만든다고 가정한 예입니다. **실제로 있는 API가 아닙니다.** 파일을 그대로 만들면 동작합니다.

**1. 형식을 정합니다.** `app/schemas/redirect_check.py`

```python
"""이동 경로 확인 API의 요청과 응답 형식입니다."""

from pydantic import BaseModel


class RedirectCheckReq(BaseModel):
    """확인할 client와 이동 경로."""

    client_key: str
    redirect_after: str


class RedirectCheckRes(BaseModel):
    """허용 여부."""

    allowed: bool
```

**2. 라우터를 만듭니다.** `app/routers/redirect_check.py`. 허용 여부를 판단하는 코드는 라우터에 쓰지 않고 이미 있는 `redirect_allowed`를 부릅니다.

```python
"""이동 경로 확인 라우터입니다."""

from fastapi import APIRouter

from app.config import logger
from app.schemas.redirect_check import RedirectCheckReq, RedirectCheckRes
from app.utils.client_resolver import resolve_client
from app.utils.redirects import redirect_allowed

router = APIRouter(tags=["auth-relay"])


@router.post("/redirect-check")
async def check_redirect(body: RedirectCheckReq) -> RedirectCheckRes:
    """client에 허용된 이동 경로인지 확인한다."""
    cfg = resolve_client(body.client_key)
    allowed = redirect_allowed(cfg, body.redirect_after)
    logger.info("redirect_check: client_key=%s allowed=%s", body.client_key, allowed)
    return RedirectCheckRes(allowed=allowed)
```

**3. 등록합니다.**

```python
# app/routers/__init__.py: 한 줄을 더하고, 이름을 __all__에도 넣습니다
from .redirect_check import router as redirect_check_router

# main.py: app.routers에서 불러오는 이름에 redirect_check_router를 더한 뒤
app.include_router(redirect_check_router)
```

**4. 테스트합니다.** `tests/routers/test_redirect_check.py`. 되는 경우와 거절하는 경우를 모두 확인합니다.

```python
from fastapi.testclient import TestClient
import pytest

from app.routers import redirect_check
from app.utils.clients import ClientConfig
from main import app


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    cfg = ClientConfig(
        key="test-bot",
        base_url="https://relay.example.com",
        raw={
            "issuer": "https://auth.example.com/realms/test",
            "client_id": "test-bot",
            "client_secret": "test-secret",
            "redirect_uri": "https://relay.example.com/oidc/callback",
            "redirect_after_allowlist": ["/login"],
        },
    )
    monkeypatch.setattr(redirect_check, "resolve_client", lambda _key: cfg)
    return TestClient(app)


@pytest.mark.parametrize(
    ("path", "allowed"),
    [("/login/success", True), ("https://evil.example/steal", False)],
)
def test_redirect_check(client: TestClient, path: str, allowed: bool) -> None:
    response = client.post(
        "/redirect-check", json={"client_key": "test-bot", "redirect_after": path}
    )

    assert response.status_code == 200
    assert response.json() == {"allowed": allowed}
```

**5. 확인합니다.**

```bash
uv run pytest -q
uv run ruff check app/routers/redirect_check.py app/schemas/redirect_check.py
uv run ruff format --check app/routers/redirect_check.py app/schemas/redirect_check.py
```

**6. 문서를 고칩니다.** `docs/api.md`에 호출 방법을 쓰고 [명세를 다시 뽑습니다](api.md#api-합의와-병렬-개발).

연습이었다면 만든 파일과 등록한 줄을 지웁니다.

## 예시: 좋은 코드와 나쁜 코드

오류는 호출한 쪽이 구분할 수 있는 코드로 알리고, 원인은 로그에 남깁니다.

```python
# 나쁨: 실패했는데 성공처럼 지나갑니다
try:
    save_deletion(envelope, payload)
except Exception:
    pass

# 좋음: 원인을 로그에 남기고 실패로 응답합니다
try:
    created = await run_in_threadpool(save_deletion, envelope, payload)
except Exception as e:
    logger.exception("account_deletion: store failed (event_id=%s)", event_id)
    raise HTTPException(
        status.HTTP_500_INTERNAL_SERVER_ERROR, "storage_failed"
    ) from e
```

로그에는 찾을 때 쓸 식별자만 남깁니다.

```python
# 나쁨: 이메일과 토큰이 로그에 남습니다
logger.info("deleted: %s", payload)

# 좋음
logger.info("account_deletion: accepted (event_id=%s)", event_id)
```

## 제안 (예시안)

팀이 정하지 않아 예시로 적었습니다. 정해지면 위로 옮깁니다.

| 정할 것 | 예시안 |
| --- | --- |
| 테스트 범위 | 새 기능과 버그 수정에는 테스트를 붙입니다. 성공 하나, 실패 하나를 최소로 합니다 |
| docstring 말투 | 한국어 `~한다`로 씁니다 |
| 함수 크기 | 한 함수는 한 가지 일만 하고, 50줄을 넘으면 나눌 수 있는지 봅니다 |
| 핵심 기능의 위치 | 지금은 `app/utils/`에 둡니다. 묶음별 폴더로 나눌지는 따로 정합니다 |

브랜치, 커밋, PR 규칙은 [sandol-auth의 작업 규칙](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/conventions.md)에 있습니다.
