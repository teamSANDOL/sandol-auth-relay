import asyncio
import base64
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from diskcache import Cache
import httpx
import jwt
import pytest

from app.config import Config
from app.routers import account_deletion as account_deletion_router
from app.utils import account_deletion_followup as followup
from app.utils.account_deletion import save_deletion
from main import app

KEY = os.urandom(32)
EMAIL = "secret-user@example.com"
APPLE_REFRESH = "secret-apple-refresh-token"
ADMIN_KEY = "secret-kakao-admin-key"
STORE_KEY = "Sandori:user-1"
APPLE_IDENTITY = {
    "provider": "apple",
    "provider_user_id": "apple-1",
    "refresh_token": APPLE_REFRESH,
    "client_id": "kr.sandori.app",
}
KAKAO_IDENTITY = {"provider": "kakao", "provider_user_id": "12345"}
APPLE_ONLY: list[dict[str, Any]] = [APPLE_IDENTITY]
KAKAO_ONLY: list[dict[str, Any]] = [KAKAO_IDENTITY]
NOW = datetime(2026, 11, 26, 3, 0, tzinfo=timezone.utc)


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode()


def encrypt(payload: dict[str, Any], key: bytes = KEY) -> dict[str, str]:
    iv = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(iv, json.dumps(payload).encode(), None)
    return {"kid": "v1", "iv": b64(iv), "ciphertext": b64(ciphertext)}


def make_payload(identities: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "event_id": "event-1",
        "occurred_at": "2026-11-26T03:00:00Z",
        "realm": "Sandori",
        "user_id": "user-1",
        "email": EMAIL,
        "identities": [APPLE_IDENTITY, KAKAO_IDENTITY]
        if identities is None
        else identities,
    }


def seed(
    identities: list[dict[str, Any]] | None = None,
    received_at: datetime = NOW,
    key: bytes = KEY,
) -> None:
    payload = make_payload(identities)
    assert save_deletion(encrypt(payload, key), payload)
    with Cache(Config.DELETION_STORE_DIR) as cache:
        record = cache.get(STORE_KEY)
        cache.set(STORE_KEY, {**record, "received_at": received_at.isoformat()})


def read_record() -> dict[str, Any] | None:
    with Cache(Config.DELETION_STORE_DIR) as cache:
        return cache.get(STORE_KEY)


class FakeProviders:
    """Apple·카카오 응답을 흉내 내고 받은 요청을 모은다."""

    def __init__(self) -> None:
        self.apple = httpx.Response(200)
        self.kakao = httpx.Response(200, json={"id": 12345})
        # Keycloak 사용자 조회: 기본은 삭제 완료(404)
        self.keycloak_user = httpx.Response(404)
        # handol-bff 푸시 기기 삭제: 기본은 성공(204). 예외를 넣으면 그대로 던진다
        self.bff: httpx.Response | Exception = httpx.Response(204)
        self.requests: list[httpx.Request] = []

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        await asyncio.sleep(0)
        if request.url.host == "keycloak":
            if request.url.path.endswith("/token"):
                return httpx.Response(200, json={"access_token": "kc-bearer"})
            return self.keycloak_user
        if request.url.host == "appleid.apple.com":
            return self.apple
        if request.url.host == "handol-bff":
            if isinstance(self.bff, Exception):
                raise self.bff
            return self.bff
        return self.kakao

    def hosts(self) -> list[str]:
        return [r.url.host for r in self.requests if r.url.host != "keycloak"]

    def outside(self) -> list[httpx.Request]:
        """Keycloak 사용자 확인을 뺀 provider 요청."""
        return [r for r in self.requests if r.url.host != "keycloak"]

    def keycloak_paths(self) -> list[str]:
        return [r.url.path for r in self.requests if r.url.host == "keycloak"]

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))


def run(providers: FakeProviders, now: datetime = NOW, key: str = STORE_KEY) -> None:
    async def go() -> None:
        async with providers.client() as client:
            await followup.process_deletion(key, client, now)

    asyncio.run(go())


@pytest.fixture
def apple_key(tmp_path: Path) -> ec.EllipticCurvePrivateKey:
    private_key = ec.generate_private_key(ec.SECP256R1())
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (tmp_path / "AuthKey_TEST.p8").write_bytes(pem)
    return private_key


@pytest.fixture(autouse=True)
def configured(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, apple_key: object
) -> None:
    monkeypatch.setattr(Config, "SANDOL_DELETION_KEY", b64(KEY))
    monkeypatch.setattr(Config, "SANDOL_DELETION_KEY_ID", "v1")
    monkeypatch.setattr(Config, "DELETION_STORE_DIR", str(tmp_path / "store"))
    monkeypatch.setattr(Config, "APPLE_TEAM_ID", "TEAM123456")
    monkeypatch.setattr(Config, "APPLE_KEY_ID", "KEY1234567")
    monkeypatch.setattr(
        Config, "APPLE_PRIVATE_KEY_PATH", str(tmp_path / "AuthKey_TEST.p8")
    )
    monkeypatch.setattr(Config, "KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setattr(Config, "KC_ADMIN_URL", "http://keycloak:8080/auth")
    monkeypatch.setattr(Config, "KC_ADMIN_REALM", "Sandori")
    monkeypatch.setattr(Config, "KC_ADMIN_CLIENT_ID", "sandol-auth-relay-admin")
    monkeypatch.setattr(Config, "KC_ADMIN_CLIENT_SECRET", "kc-client-cred")
    # 개발자 셸의 환경변수와 상관없이 기본은 handol-bff 단계 없음
    monkeypatch.setattr(Config, "HANDOL_BFF_INTERNAL_URL", "")
    monkeypatch.setattr(Config, "HANDOL_BFF_HMAC_SECRET", "")


def test_all_success_deletes_record_and_sends_expected_requests(
    apple_key: ec.EllipticCurvePrivateKey,
) -> None:
    seed()
    providers = FakeProviders()

    run(providers)

    assert read_record() is None
    apple, kakao = providers.outside()
    apple_form = parse_qs(apple.content.decode())
    assert str(apple.url) == "https://appleid.apple.com/auth/revoke"
    assert apple_form["client_id"] == ["kr.sandori.app"]
    assert apple_form["token"] == [APPLE_REFRESH]
    assert apple_form["token_type_hint"] == ["refresh_token"]
    secret = apple_form["client_secret"][0]
    assert jwt.get_unverified_header(secret)["kid"] == "KEY1234567"
    claims = jwt.decode(
        secret,
        apple_key.public_key(),
        algorithms=["ES256"],
        audience="https://appleid.apple.com",
    )
    assert claims["iss"] == "TEAM123456"
    assert claims["sub"] == "kr.sandori.app"
    assert str(kakao.url) == "https://kapi.kakao.com/v1/user/unlink"
    assert kakao.headers["Authorization"] == f"KakaoAK {ADMIN_KEY}"
    assert parse_qs(kakao.content.decode()) == {
        "target_id_type": ["user_id"],
        "target_id": ["12345"],
    }


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(200), ("success", "ok")),
        (
            httpx.Response(400, json={"error": "invalid_grant"}),
            ("success", "invalid_grant"),
        ),
        (
            httpx.Response(400, json={"error": "invalid_request"}),
            ("retry", "invalid_request"),
        ),
        (
            httpx.Response(400, json={"error": "invalid_client"}),
            ("retry", "invalid_client"),
        ),
        (httpx.Response(400, json={"error": "made_up"}), ("retry", "http_400")),
        (httpx.Response(429), ("retry", "http_429")),
        (httpx.Response(503, text="down"), ("retry", "http_503")),
    ],
)
def test_classify_apple(response: httpx.Response, expected: tuple[str, str]) -> None:
    assert followup.classify_apple(response) == expected


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(200, json={"id": 1}), ("success", "ok")),
        (httpx.Response(400, json={"code": -101}), ("success", "kakao_-101")),
        (httpx.Response(400, json={"code": -2}), ("failed", "kakao_-2")),
        (httpx.Response(400, json={"code": -103}), ("failed", "kakao_-103")),
        (httpx.Response(401, json={"code": -401}), ("retry", "kakao_-401")),
        (httpx.Response(400, json={"code": -10}), ("retry", "kakao_-10")),
        (httpx.Response(503, json={"code": -9798}), ("retry", "kakao_-9798")),
        (httpx.Response(502, text="bad gateway"), ("retry", "http_502")),
    ],
)
def test_classify_kakao(response: httpx.Response, expected: tuple[str, str]) -> None:
    assert followup.classify_kakao(response) == expected


@pytest.mark.parametrize(
    ("identity", "code"),
    [
        ({**APPLE_IDENTITY, "refresh_token": None}, "missing_refresh_token"),
        ({**APPLE_IDENTITY, "client_id": None}, "missing_client_id"),
        ({**KAKAO_IDENTITY, "provider_user_id": ""}, "missing_provider_user_id"),
    ],
)
def test_missing_values_fail_at_once_without_request(
    identity: dict[str, Any], code: str
) -> None:
    seed([identity])
    providers = FakeProviders()

    run(providers)

    record = read_record()
    assert providers.outside() == []
    assert record["status"] == "failed"
    provider = identity["provider"]
    assert record["providers"][provider] == {
        "result": "failed",
        "attempts": 1,
        "last_error": code,
    }


def test_already_revoked_counts_as_success() -> None:
    seed()
    providers = FakeProviders()
    providers.apple = httpx.Response(400, json={"error": "invalid_grant"})
    providers.kakao = httpx.Response(400, json={"code": -101})

    run(providers)

    assert read_record() is None


def test_temporary_error_keeps_pending_and_retries_only_unfinished() -> None:
    seed()
    providers = FakeProviders()
    providers.kakao = httpx.Response(503, text="down")

    run(providers)

    record = read_record()
    assert record["status"] == "pending"
    assert record["providers"]["apple"]["result"] == "success"
    assert record["providers"]["kakao"] == {
        "result": "retry",
        "attempts": 1,
        "last_error": "http_503",
    }

    providers.kakao = httpx.Response(200, json={"id": 12345})
    run(providers, NOW + timedelta(days=1))

    assert read_record() is None
    assert providers.hosts() == [
        "appleid.apple.com",
        "kapi.kakao.com",
        "kapi.kakao.com",
    ]


@pytest.mark.parametrize(
    ("setting", "provider", "code"),
    [
        ("KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY", "kakao", "kakao_not_configured"),
        ("APPLE_TEAM_ID", "apple", "apple_not_configured"),
    ],
)
def test_missing_settings_are_temporary(
    monkeypatch: pytest.MonkeyPatch, setting: str, provider: str, code: str
) -> None:
    monkeypatch.setattr(Config, setting, "")
    seed()

    run(FakeProviders())

    record = read_record()
    assert record["status"] == "pending"
    assert record["providers"][provider]["result"] == "retry"
    assert record["providers"][provider]["last_error"] == code


def test_broken_apple_key_is_temporary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    broken = tmp_path / "broken.p8"
    broken.write_text("not a key")
    monkeypatch.setattr(Config, "APPLE_PRIVATE_KEY_PATH", str(broken))
    seed(APPLE_ONLY)

    run(FakeProviders())

    assert read_record()["providers"]["apple"]["last_error"] == "apple_key_invalid"


def test_network_error_is_temporary() -> None:
    seed(KAKAO_ONLY)

    providers = FakeProviders()

    async def fail(request: httpx.Request) -> httpx.Response:
        if request.url.host == "keycloak":
            return await providers.handle(request)
        raise httpx.ConnectError("boom", request=request)

    async def go() -> None:
        transport = httpx.MockTransport(fail)
        async with httpx.AsyncClient(transport=transport) as client:
            await followup.process_deletion(STORE_KEY, client, NOW)

    asyncio.run(go())

    assert read_record()["providers"]["kakao"]["last_error"] == "network_error"


@pytest.mark.parametrize(
    ("age", "status"),
    [
        (timedelta(days=7) - timedelta(seconds=1), "pending"),
        (timedelta(days=7), "failed"),
    ],
)
def test_seven_day_boundary(age: timedelta, status: str) -> None:
    seed(KAKAO_ONLY, received_at=NOW - age)
    providers = FakeProviders()
    providers.kakao = httpx.Response(503, text="down")

    run(providers)

    record = read_record()
    assert record["status"] == status
    expected = "failed" if status == "failed" else "retry"
    assert record["providers"]["kakao"]["result"] == expected
    assert record["providers"]["kakao"]["last_error"] == "http_503"


def test_final_failure_is_not_retried(caplog: pytest.LogCaptureFixture) -> None:
    seed([{**APPLE_IDENTITY, "refresh_token": None}])
    with caplog.at_level(logging.ERROR, logger="sandol-auth-relay-service"):
        run(FakeProviders())
    assert "final failure" in caplog.text
    providers = FakeProviders()

    run(providers, NOW + timedelta(days=1))

    assert read_record()["providers"]["apple"]["attempts"] == 1
    assert providers.outside() == []


def test_no_identities_deletes_record_without_request(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seed([{"provider": "google", "provider_user_id": "g-1"}])
    providers = FakeProviders()

    with caplog.at_level(logging.WARNING, logger="sandol-auth-relay-service"):
        run(providers)

    assert "unsupported provider skipped" in caplog.text
    assert "provider=google" in caplog.text

    assert read_record() is None
    assert providers.outside() == []


def test_decryption_failure_is_temporary() -> None:
    seed(received_at=NOW, key=os.urandom(32))
    providers = FakeProviders()

    run(providers)

    record = read_record()
    assert record["status"] == "pending"
    assert record["last_error"] == "decryption_failed"
    assert providers.outside() == []


def test_same_record_is_not_processed_twice_at_once() -> None:
    seed(KAKAO_ONLY)
    providers = FakeProviders()

    async def go() -> None:
        async with providers.client() as client:
            await asyncio.gather(
                followup.process_deletion(STORE_KEY, client, NOW),
                followup.process_deletion(STORE_KEY, client, NOW),
            )

    asyncio.run(go())

    assert providers.hosts() == ["kapi.kakao.com"]
    assert read_record() is None


def test_retry_pending_skips_final_failures() -> None:
    seed(KAKAO_ONLY)
    with Cache(Config.DELETION_STORE_DIR) as cache:
        failed = {**cache.get(STORE_KEY), "status": "failed"}
        cache.set("Sandori:user-2", failed)
    providers = FakeProviders()

    async def go() -> None:
        async with providers.client() as client:
            await followup.retry_pending(client, NOW)

    asyncio.run(go())

    assert providers.hosts() == ["kapi.kakao.com"]
    with Cache(Config.DELETION_STORE_DIR) as cache:
        assert STORE_KEY not in cache
        assert "Sandori:user-2" in cache


@pytest.mark.parametrize(
    ("now", "seconds"),
    [
        (datetime(2026, 11, 25, 15, 30, tzinfo=timezone.utc), 1800),  # 00:30 KST
        (datetime(2026, 11, 25, 16, 0, tzinfo=timezone.utc), 86400),  # 01:00 KST
        (datetime(2026, 11, 25, 15, 59, 59, tzinfo=timezone.utc), 1),
        (datetime(2026, 11, 25, 17, 0, tzinfo=timezone.utc), 82800),  # 02:00 KST
    ],
)
def test_seconds_until_next_run(now: datetime, seconds: float) -> None:
    assert followup.seconds_until_next_run(now) == seconds


def test_store_and_logs_keep_no_secrets(caplog: pytest.LogCaptureFixture) -> None:
    seed()
    providers = FakeProviders()
    providers.apple = httpx.Response(400, json={"error": "invalid_client"})
    providers.kakao = httpx.Response(401, json={"code": -401, "msg": ADMIN_KEY})

    with caplog.at_level(logging.DEBUG, logger="sandol-auth-relay-service"):
        run(providers)

    secret = parse_qs(providers.outside()[0].content.decode())["client_secret"][0]
    contents = b"".join(
        path.read_bytes()
        for path in Path(Config.DELETION_STORE_DIR).rglob("*")
        if path.is_file()
    )
    assert b"invalid_client" in contents
    assert "event-1" in caplog.text
    for value in (EMAIL, APPLE_REFRESH, ADMIN_KEY, secret, b64(KEY)):
        assert value not in caplog.text
        assert value.encode() not in contents


def test_response_is_sent_before_followup(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []

    async def fake_process(key: str, **_kwargs: object) -> None:
        events.append(f"process:{key}")

    monkeypatch.setattr(account_deletion_router, "process_deletion", fake_process)
    fresh = {**make_payload(), "occurred_at": datetime.now(timezone.utc).isoformat()}
    body = json.dumps(encrypt(fresh)).encode()
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/relay/internal/account-deletions",
        "raw_path": b"/relay/internal/account-deletions",
        "root_path": "",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
        "client": ("127.0.0.1", 1234),
        "server": ("auth-relay", 8000),
    }
    messages = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive() -> dict[str, Any]:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            events.append(f"response:{message['status']}")

    asyncio.run(app(scope, receive, send))

    assert events == ["response:202", f"process:{STORE_KEY}"]


def test_success_mixed_with_final_failure_keeps_failed_record() -> None:
    seed([{**APPLE_IDENTITY, "refresh_token": None}, KAKAO_IDENTITY])

    run(FakeProviders())

    record = read_record()
    assert record["status"] == "failed"
    assert record["providers"]["apple"]["result"] == "failed"
    assert record["providers"]["kakao"]["result"] == "success"


def test_kakao_not_linked_is_logged_as_already_done(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seed(KAKAO_ONLY)
    providers = FakeProviders()
    providers.kakao = httpx.Response(400, json={"code": -101})

    with caplog.at_level(logging.WARNING, logger="sandol-auth-relay-service"):
        run(providers)

    assert read_record() is None
    assert (
        f"treated as already done (key={STORE_KEY}, provider=kakao, code=kakao_-101)"
        in caplog.text
    )
    assert ADMIN_KEY not in caplog.text


def test_handler_crash_is_temporary(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def boom(_client: httpx.AsyncClient, _identity: dict[str, Any]) -> Any:
        raise RuntimeError(APPLE_REFRESH)

    monkeypatch.setitem(followup.HANDLERS, "apple", boom)
    seed()
    providers = FakeProviders()

    with caplog.at_level(logging.DEBUG, logger="sandol-auth-relay-service"):
        run(providers)

    record = read_record()
    assert record["status"] == "pending"
    assert record["providers"]["apple"] == {
        "result": "retry",
        "attempts": 1,
        "last_error": "unexpected_error",
    }
    assert record["providers"]["kakao"]["result"] == "success"
    assert "provider handler crashed" in caplog.text
    assert APPLE_REFRESH not in caplog.text


@pytest.mark.parametrize("received_at", [None, "not-a-date", "2026-11-26T03:00:00"])
def test_unreadable_received_at_ends_as_final_failure(
    received_at: str | None, caplog: pytest.LogCaptureFixture
) -> None:
    seed(KAKAO_ONLY)
    with Cache(Config.DELETION_STORE_DIR) as cache:
        record = cache.get(STORE_KEY)
        if received_at is None:
            del record["received_at"]
        else:
            record["received_at"] = received_at
        cache.set(STORE_KEY, record)
    providers = FakeProviders()
    providers.kakao = httpx.Response(503, text="down")

    with caplog.at_level(logging.ERROR, logger="sandol-auth-relay-service"):
        run(providers)

    stored = read_record()
    assert stored["status"] == "failed"
    assert stored["providers"]["kakao"]["result"] == "failed"
    assert "invalid received_at" in caplog.text


def test_daily_retry_keeps_running_after_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []

    async def no_wait(_seconds: float) -> None:
        return None

    async def flaky_retry() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("first run fails")
        # 두 번째 실행까지 왔으면 루프가 살아 있다는 뜻이니 끝낸다
        raise asyncio.CancelledError

    monkeypatch.setattr(followup.asyncio, "sleep", no_wait)
    monkeypatch.setattr(followup, "retry_pending", flaky_retry)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(followup.run_daily_retry())

    assert len(calls) == 2


def test_user_still_in_keycloak_is_not_processed_yet() -> None:
    seed()
    providers = FakeProviders()
    providers.keycloak_user = httpx.Response(200, json={"id": "user-1"})

    run(providers)

    assert providers.hosts() == []
    assert providers.keycloak_paths()[-1] == "/auth/admin/realms/Sandori/users/user-1"
    record = read_record()
    assert record["status"] == "pending"
    assert record["last_error"] == "user_still_exists"


def test_rolled_back_deletion_is_dropped_after_window(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seed(received_at=NOW - timedelta(days=7))
    providers = FakeProviders()
    providers.keycloak_user = httpx.Response(200, json={"id": "user-1"})

    with caplog.at_level(logging.WARNING, logger="sandol-auth-relay-service"):
        run(providers)

    assert providers.hosts() == []
    assert read_record() is None
    assert "rolled back" in caplog.text


def test_keycloak_check_failure_keeps_waiting() -> None:
    seed()
    providers = FakeProviders()
    providers.keycloak_user = httpx.Response(503)

    run(providers)

    assert providers.hosts() == []
    assert read_record()["last_error"] == "kc_http_503"


def test_record_replaced_during_processing_is_kept_and_processed() -> None:
    seed(KAKAO_ONLY)
    providers = FakeProviders()
    original = providers.handle
    replaced: list[bool] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        if request.url.host == "kapi.kakao.com" and not replaced:
            replaced.append(True)
            newer = {**make_payload(APPLE_ONLY), "event_id": "event-2"}
            save_deletion(encrypt(newer), newer)
            await followup.process_deletion(STORE_KEY)
            return httpx.Response(503, text="down")
        return await original(request)

    async def go() -> None:
        transport = httpx.MockTransport(handle)
        async with httpx.AsyncClient(transport=transport) as client:
            await followup.process_deletion(STORE_KEY, client, NOW)

    asyncio.run(go())

    # 옛 기록의 결과(카카오 일시 오류)로 새 기록을 덮지 않고, 새 기록을 바로 처리한다
    assert read_record() is None
    assert providers.hosts() == ["appleid.apple.com"]


def test_first_attempt_waits_before_processing(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(followup.asyncio, "sleep", fake_sleep)
    seed()

    async def go() -> None:
        async with FakeProviders().client() as client:
            await followup.process_deletion(STORE_KEY, client, NOW, delay=3.0)

    asyncio.run(go())

    # 가짜 HTTP 처리기의 sleep(0)은 빼고 본다
    assert [w for w in waits if w] == [3.0]


BFF_KEY = "bff-shared-hmac-value"


@pytest.fixture
def bff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Config, "HANDOL_BFF_INTERNAL_URL", "http://handol-bff/bff")
    monkeypatch.setattr(Config, "HANDOL_BFF_HMAC_SECRET", BFF_KEY)


def bff_requests(providers: FakeProviders) -> list[httpx.Request]:
    return [r for r in providers.requests if r.url.host == "handol-bff"]


def test_bff_is_skipped_when_url_is_not_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Config, "HANDOL_BFF_HMAC_SECRET", BFF_KEY)
    seed([])
    providers = FakeProviders()

    run(providers)

    assert read_record() is None
    assert providers.outside() == []


@pytest.mark.usefixtures("bff")
def test_bff_devices_are_deleted_with_signed_request() -> None:
    seed()
    providers = FakeProviders()

    run(providers)

    assert read_record() is None
    (request,) = bff_requests(providers)
    assert request.method == "DELETE"
    assert str(request.url) == "http://handol-bff/bff/internal/users/user-1"
    ts = request.headers["X-Relay-Timestamp"]
    # handol-bff verify_relay_signature와 같은 계산
    canonical = json.dumps(
        {"aud": "bff", "method": "DELETE", "sub": "user-1", "ts": int(ts)},
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=False,
    )
    mac = hmac.new(BFF_KEY.encode(), canonical.encode(), hashlib.sha256)
    expected = base64.urlsafe_b64encode(mac.digest()).decode().rstrip("=")
    assert request.headers["X-Relay-Signature"] == expected


@pytest.mark.usefixtures("bff")
@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(503, text="down"), "http_503"),
        (httpx.Response(401, json={"detail": "Invalid"}), "http_401"),
        (httpx.ConnectError("refused"), "network_error"),
    ],
)
def test_bff_error_keeps_pending_and_retries_only_bff(
    response: httpx.Response | Exception, code: str
) -> None:
    seed()
    providers = FakeProviders()
    providers.bff = response

    run(providers)

    record = read_record()
    assert record["status"] == "pending"
    assert record["providers"]["handol_bff"] == {
        "result": "retry",
        "attempts": 1,
        "last_error": code,
    }
    assert record["providers"]["apple"]["result"] == "success"

    providers.bff = httpx.Response(204)
    run(providers, NOW + timedelta(days=1))

    assert read_record() is None
    assert providers.hosts() == [
        "handol-bff",
        "appleid.apple.com",
        "kapi.kakao.com",
        "handol-bff",
    ]


@pytest.mark.usefixtures("bff")
def test_bff_missing_secret_is_temporary_without_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(Config, "HANDOL_BFF_HMAC_SECRET", "")
    seed([])
    providers = FakeProviders()

    run(providers)

    record = read_record()
    assert record["status"] == "pending"
    assert record["providers"]["handol_bff"]["last_error"] == "bff_not_configured"
    assert bff_requests(providers) == []


@pytest.mark.usefixtures("bff")
def test_bff_error_after_seven_days_is_final_failure() -> None:
    seed([], received_at=NOW - timedelta(days=7))
    providers = FakeProviders()
    providers.bff = httpx.Response(503, text="down")

    run(providers)

    record = read_record()
    assert record["status"] == "failed"
    assert record["providers"]["handol_bff"]["result"] == "failed"


@pytest.mark.usefixtures("bff")
def test_bff_is_called_once_even_when_decryption_fails() -> None:
    seed(received_at=NOW, key=os.urandom(32))
    providers = FakeProviders()

    run(providers)
    run(providers, NOW + timedelta(days=1))

    record = read_record()
    assert record["status"] == "pending"
    assert record["providers"]["handol_bff"]["result"] == "success"
    assert len(bff_requests(providers)) == 1


@pytest.mark.usefixtures("bff")
def test_bff_is_not_called_while_user_still_exists() -> None:
    seed([])
    providers = FakeProviders()
    providers.keycloak_user = httpx.Response(200, json={"id": "user-1"})

    run(providers)

    assert bff_requests(providers) == []
