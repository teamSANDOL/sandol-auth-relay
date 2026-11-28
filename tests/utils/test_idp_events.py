import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
from typing import Any

from diskcache import Cache
import httpx
import pytest

from app.config import Config
from app.utils import idp_events

NOW = datetime(2026, 11, 26, 3, 0, tzinfo=timezone.utc)
EVENT_TIME = int(NOW.timestamp())
KAKAO_ID = "4001234567"
APPLE_SUB = "001234.secretapplesub.0219"
USER_ID = "kc-user-1"
KC_CLIENT_CRED = "admin-client-cred-value"
KC_BEARER = "admin-bearer-value"
USERS_PATH = "/auth/admin/realms/Sandori/users"
USER_PATH = f"{USERS_PATH}/{USER_ID}"


class FakeKeycloak:
    """Keycloak Admin API를 흉내 내고 받은 요청을 모은다."""

    def __init__(self) -> None:
        self.users: list[dict[str, Any]] = [
            {"id": USER_ID, "createdTimestamp": (EVENT_TIME - 3600) * 1000}
        ]
        self.links: list[dict[str, Any]] = [{"identityProvider": "Kakao"}]
        self.credentials: list[dict[str, Any]] = []
        self.user_rep: dict[str, Any] = {
            "id": USER_ID,
            "username": "user",
            "attributes": {"locale": ["ko"]},
        }
        self.fail: dict[tuple[str, str], int] = {}
        # 사용자 프로필 설정에 없는 속성을 Keycloak이 조용히 버리는 경우를 흉내 낸다
        self.drop_attributes = False
        self.sessions: list[dict[str, Any]] = []
        # 카카오 사용자 정보 조회(어드민 키): 기본은 앱에 연결되지 않은 사용자(-101)
        self.kakao = httpx.Response(400, json={"code": -101})
        self.requests: list[httpx.Request] = []

    def calls(self) -> list[tuple[str, str]]:
        return [(r.method, r.url.path) for r in self.requests]

    def routes(self) -> dict[tuple[str, str], Any]:
        return {
            ("GET", USERS_PATH): self.users,
            ("GET", f"{USER_PATH}/federated-identity"): self.links,
            ("GET", f"{USER_PATH}/credentials"): self.credentials,
            ("GET", USER_PATH): self.user_rep,
            ("GET", f"{USER_PATH}/sessions"): self.sessions,
        }

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host == "kapi.kakao.com":
            return self.kakao
        key = (request.method, request.url.path)
        if key in self.fail:
            return httpx.Response(self.fail[key])
        if request.url.path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": KC_BEARER})
        assert request.headers["Authorization"] == f"Bearer {KC_BEARER}"
        if key == ("PUT", USER_PATH):
            self.user_rep = json.loads(request.content)
            if self.drop_attributes:
                self.user_rep["attributes"].pop("email_deliverable", None)
        body = self.routes().get(key)
        return httpx.Response(204) if body is None else httpx.Response(200, json=body)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))


@pytest.fixture(autouse=True)
def configured(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(Config, "DELETION_STORE_DIR", str(tmp_path / "store"))
    monkeypatch.setattr(Config, "KC_ADMIN_URL", "http://keycloak:8080/auth")
    monkeypatch.setattr(Config, "KC_ADMIN_REALM", "Sandori")
    monkeypatch.setattr(Config, "KC_ADMIN_CLIENT_ID", "sandol-auth-relay")
    monkeypatch.setattr(Config, "KC_ADMIN_CLIENT_SECRET", KC_CLIENT_CRED)
    monkeypatch.setattr(Config, "KC_KAKAO_IDP_ALIAS", "Kakao")
    monkeypatch.setattr(Config, "KC_APPLE_IDP_ALIAS", "apple")
    monkeypatch.setattr(Config, "KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY", "kakao-admin-value")


def seed(action: str = idp_events.ACTION_UNLINK, alias: str = "Kakao") -> str:
    idp_user_id = KAKAO_ID if alias == "Kakao" else APPLE_SUB
    record = idp_events.new_record(action, alias, idp_user_id, EVENT_TIME, NOW)
    return idp_events.save_event(record)


def stored(key: str) -> dict[str, Any] | None:
    with idp_events.open_events_store() as cache:
        return cache.get(key)


def run(kc: FakeKeycloak, key: str, now: datetime = NOW) -> None:
    async def go() -> None:
        async with kc.client() as client:
            await idp_events.process_event(key, client, now)

    asyncio.run(go())


def test_sole_kakao_login_deletes_user() -> None:
    key = seed()
    kc = FakeKeycloak()

    run(kc, key)

    assert ("DELETE", f"/auth/admin/realms/Sandori/users/{USER_ID}") in kc.calls()
    lookup = kc.requests[1]
    assert lookup.url.params["idpAlias"] == "Kakao"
    assert lookup.url.params["idpUserId"] == KAKAO_ID
    assert stored(key)["status"] == "done"


@pytest.mark.parametrize(
    ("links", "credentials"),
    [
        ([{"identityProvider": "Kakao"}], [{"type": "password"}]),
        ([{"identityProvider": "Kakao"}, {"identityProvider": "apple"}], []),
    ],
)
def test_other_login_method_removes_only_link_and_sessions(
    links: list[dict[str, Any]], credentials: list[dict[str, Any]]
) -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.links = links
    kc.credentials = credentials

    run(kc, key)

    user_path = f"/auth/admin/realms/Sandori/users/{USER_ID}"
    assert ("DELETE", f"{user_path}/federated-identity/Kakao") in kc.calls()
    assert ("POST", f"{user_path}/logout") in kc.calls()
    assert ("DELETE", user_path) not in kc.calls()
    assert stored(key)["status"] == "done"


def test_otp_only_is_not_a_login_method() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.credentials = [{"type": "otp"}]

    run(kc, key)

    assert ("DELETE", f"/auth/admin/realms/Sandori/users/{USER_ID}") in kc.calls()


@pytest.mark.parametrize(
    "broken",
    [
        ("GET", f"/auth/admin/realms/Sandori/users/{USER_ID}/credentials"),
        ("GET", f"/auth/admin/realms/Sandori/users/{USER_ID}/federated-identity"),
        ("GET", "/auth/admin/realms/Sandori/users"),
        ("POST", "/auth/realms/Sandori/protocol/openid-connect/token"),
    ],
)
def test_keycloak_lookup_failure_changes_nothing_and_retries(
    broken: tuple[str, str],
) -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.fail[broken] = 503

    run(kc, key)

    assert not [c for c in kc.calls() if c[0] in ("DELETE", "PUT")]
    record = stored(key)
    assert record["status"] == "pending"
    assert record["attempts"] == 1
    assert record["last_error"] == "kc_http_503"


def test_network_error_is_retried() -> None:
    key = seed()

    async def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    async def go() -> None:
        transport = httpx.MockTransport(fail)
        async with httpx.AsyncClient(transport=transport) as client:
            await idp_events.process_event(key, client, NOW)

    asyncio.run(go())

    assert stored(key)["last_error"] == "kc_network_error"


def test_missing_admin_credentials_is_temporary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(Config, "KC_ADMIN_CLIENT_SECRET", "")
    key = seed()
    kc = FakeKeycloak()

    run(kc, key)

    assert kc.requests == []
    assert stored(key)["last_error"] == "kc_not_configured"


def test_delete_blocked_by_extension_is_retried_then_succeeds() -> None:
    key = seed()
    kc = FakeKeycloak()
    user_path = f"/auth/admin/realms/Sandori/users/{USER_ID}"
    kc.fail[("DELETE", user_path)] = 503

    run(kc, key)
    assert stored(key)["last_error"] == "kc_http_503"

    del kc.fail[("DELETE", user_path)]
    run(kc, key, NOW + timedelta(days=1))
    assert stored(key)["status"] == "done"


def test_unknown_user_is_done_without_changes() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.users = []

    run(kc, key)

    assert not [c for c in kc.calls() if c[0] in ("DELETE", "PUT")]
    assert stored(key)["status"] == "done"


def test_user_created_after_event_is_not_touched() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.users = [{"id": USER_ID, "createdTimestamp": (EVENT_TIME + 60) * 1000}]

    run(kc, key)

    assert [c for c in kc.calls() if c[0] in ("DELETE", "PUT")] == []
    assert not [c for c in kc.calls() if c[1].endswith("/logout")]
    assert stored(key)["status"] == "done"


def test_multiple_users_for_one_link_is_not_guessed() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.users = [{"id": USER_ID}, {"id": "kc-user-2"}]

    run(kc, key)

    assert not [c for c in kc.calls() if c[0] == "DELETE"]
    assert stored(key)["last_error"] == "multiple_users"


def test_already_deleted_user_counts_as_done() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.fail[("DELETE", f"/auth/admin/realms/Sandori/users/{USER_ID}")] = 404

    run(kc, key)

    assert stored(key)["status"] == "done"


def test_seven_days_of_errors_ends_as_final_failure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.fail[("GET", "/auth/admin/realms/Sandori/users")] = 500

    with caplog.at_level(logging.ERROR, logger="sandol-auth-relay-service"):
        run(kc, key, NOW + timedelta(days=7))

    assert stored(key)["status"] == "failed"
    assert "final failure" in caplog.text

    kc.requests.clear()
    run(kc, key, NOW + timedelta(days=8))
    assert kc.requests == []


def test_email_disabled_sets_attribute_and_keeps_others() -> None:
    key = seed(idp_events.ACTION_EMAIL_DISABLED, "apple")
    kc = FakeKeycloak()

    run(kc, key)

    assert kc.requests[1].url.params["idpAlias"] == "apple"
    assert kc.user_rep["attributes"] == {
        "locale": ["ko"],
        "email_deliverable": ["false"],
    }
    assert kc.user_rep["username"] == "user"
    assert not [c for c in kc.calls() if c[0] == "DELETE"]
    assert stored(key)["status"] == "done"


def test_email_enabled_removes_attribute() -> None:
    key = seed(idp_events.ACTION_EMAIL_ENABLED, "apple")
    kc = FakeKeycloak()
    kc.user_rep["attributes"]["email_deliverable"] = ["false"]

    run(kc, key)

    assert kc.user_rep["attributes"] == {"locale": ["ko"]}
    assert stored(key)["status"] == "done"


def test_attribute_dropped_by_user_profile_is_reported() -> None:
    key = seed(idp_events.ACTION_EMAIL_DISABLED, "apple")
    kc = FakeKeycloak()
    kc.drop_attributes = True

    run(kc, key)

    assert stored(key)["last_error"] == "attribute_not_saved"


def test_duplicate_unlink_is_stored_once() -> None:
    first = seed()
    second = seed()

    assert first == second
    with Cache(str(Path(Config.DELETION_STORE_DIR) / "idp-events")) as cache:
        assert len(cache) == 1


def test_newer_email_event_replaces_older_one() -> None:
    old = idp_events.new_record(
        idp_events.ACTION_EMAIL_DISABLED, "apple", APPLE_SUB, EVENT_TIME + 10, NOW
    )
    new = idp_events.new_record(
        idp_events.ACTION_EMAIL_ENABLED, "apple", APPLE_SUB, EVENT_TIME + 20, NOW
    )
    key = idp_events.save_event(new)
    assert idp_events.save_event(old) == key

    assert stored(key)["action"] == idp_events.ACTION_EMAIL_ENABLED


def test_retry_pending_events_skips_final_failures() -> None:
    key = seed()
    with idp_events.open_events_store() as cache:
        cache.set("Kakao:unlink:other", {**cache.get(key), "status": "failed"})
    kc = FakeKeycloak()

    async def go() -> None:
        async with kc.client() as client:
            await idp_events.retry_pending_events(client, NOW)

    asyncio.run(go())

    assert stored(key)["status"] == "done"
    assert stored("Kakao:unlink:other") is not None


def test_logs_keep_no_identifiers_or_secrets(
    caplog: pytest.LogCaptureFixture,
) -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.fail[("GET", f"/auth/admin/realms/Sandori/users/{USER_ID}/credentials")] = 500

    with caplog.at_level(logging.DEBUG, logger="sandol-auth-relay-service"):
        run(kc, key)
        run(FakeKeycloak(), key, NOW + timedelta(days=1))

    for value in (KAKAO_ID, KC_CLIENT_CRED, KC_BEARER):
        assert value not in caplog.text


def test_malformed_keycloak_user_is_retried_not_stuck() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.users = [{"createdTimestamp": None}]

    run(kc, key)

    assert stored(key)["last_error"] == "unexpected_error"
    assert stored(key)["attempts"] == 1
    assert not [c for c in kc.calls() if c[0] == "DELETE"]


def apple_unlink(event_time: int = EVENT_TIME) -> str:
    record = idp_events.new_record(
        idp_events.ACTION_UNLINK, "apple", APPLE_SUB, event_time, NOW
    )
    return idp_events.save_event(record)


def test_failed_record_does_not_block_newer_unlink() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.fail[("GET", USERS_PATH)] = 500
    run(kc, key, NOW + timedelta(days=8))
    assert stored(key)["status"] == "failed"

    kc.fail.clear()
    later = NOW + timedelta(days=30)
    record = idp_events.new_record(
        idp_events.ACTION_UNLINK, "Kakao", KAKAO_ID, int(later.timestamp()), later
    )
    idp_events.save_event(record)
    run(kc, key, later)

    assert ("DELETE", USER_PATH) in kc.calls()
    assert stored(key)["status"] == "done"


def test_replayed_old_unlink_after_processing_is_ignored() -> None:
    key = seed()
    kc = FakeKeycloak()
    run(kc, key)
    kc.requests.clear()

    seed()
    run(kc, key)

    assert kc.requests == []


def test_logout_failure_keeps_link_and_retries_both() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.credentials = [{"type": "password"}]
    kc.fail[("POST", f"{USER_PATH}/logout")] = 500

    run(kc, key)

    assert ("DELETE", f"{USER_PATH}/federated-identity/Kakao") not in kc.calls()
    assert stored(key)["status"] == "pending"

    kc.fail.clear()
    run(kc, key, NOW + timedelta(days=1))

    calls = kc.calls()
    logout = calls.index(("POST", f"{USER_PATH}/logout"), 0)
    assert calls.count(("POST", f"{USER_PATH}/logout")) == 2
    assert ("DELETE", f"{USER_PATH}/federated-identity/Kakao") in calls[logout:]
    assert stored(key)["status"] == "done"


def test_kakao_still_connected_means_relinked_and_is_not_touched() -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.credentials = [{"type": "password"}]
    kc.kakao = httpx.Response(
        200, json={"id": int(KAKAO_ID), "connected_at": "2026-11-26T04:00:00Z"}
    )

    run(kc, key)

    assert [c for c in kc.calls() if c[0] in ("DELETE", "PUT")] == []
    assert not [c for c in kc.calls() if c[1].endswith("/logout")]
    assert stored(key)["status"] == "done"
    kakao = next(r for r in kc.requests if r.url.host == "kapi.kakao.com")
    assert kakao.url.path == "/v2/user/me"
    assert kakao.headers["Authorization"] == "KakaoAK kakao-admin-value"
    assert kakao.url.params["target_id_type"] == "user_id"
    assert kakao.url.params["target_id"] == KAKAO_ID


@pytest.mark.parametrize("code", [-101, -103])
def test_kakao_not_connected_confirms_unlink(code: int) -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.kakao = httpx.Response(400, json={"code": code})

    run(kc, key)

    assert ("DELETE", USER_PATH) in kc.calls()


@pytest.mark.parametrize(
    "response",
    [httpx.Response(401, json={"code": -401}), httpx.Response(503, text="down")],
)
def test_kakao_state_unknown_changes_nothing(response: httpx.Response) -> None:
    key = seed()
    kc = FakeKeycloak()
    kc.kakao = response

    run(kc, key)

    assert [c for c in kc.calls() if c[0] in ("DELETE", "PUT")] == []
    assert stored(key)["status"] == "pending"


def test_apple_login_after_event_means_relinked() -> None:
    key = apple_unlink()
    kc = FakeKeycloak()
    kc.links = [{"identityProvider": "apple"}]
    kc.credentials = [{"type": "password"}]
    kc.sessions = [{"start": (EVENT_TIME + 60) * 1000}]

    run(kc, key)

    assert [c for c in kc.calls() if c[0] in ("DELETE", "PUT")] == []
    assert stored(key)["status"] == "done"


def test_apple_sole_login_deleted_when_fresh() -> None:
    key = apple_unlink()
    kc = FakeKeycloak()
    kc.links = [{"identityProvider": "apple"}]
    kc.sessions = [{"start": (EVENT_TIME - 60) * 1000}]

    run(kc, key, NOW + timedelta(minutes=5))

    assert ("DELETE", USER_PATH) in kc.calls()


def test_apple_sole_login_not_deleted_when_late(
    caplog: pytest.LogCaptureFixture,
) -> None:
    key = apple_unlink()
    kc = FakeKeycloak()
    kc.links = [{"identityProvider": "apple"}]

    with caplog.at_level(logging.ERROR, logger="sandol-auth-relay-service"):
        run(kc, key, NOW + timedelta(days=1))

    assert ("DELETE", USER_PATH) not in kc.calls()
    assert stored(key)["status"] == "failed"
    assert stored(key)["last_error"] == "manual_review"
    assert "final failure" in caplog.text


def test_old_email_event_after_processing_is_ignored() -> None:
    kc = FakeKeycloak()
    enabled = idp_events.new_record(
        idp_events.ACTION_EMAIL_ENABLED, "apple", APPLE_SUB, EVENT_TIME, NOW
    )
    key = idp_events.save_event(enabled)
    run(kc, key)

    older = idp_events.new_record(
        idp_events.ACTION_EMAIL_DISABLED, "apple", APPLE_SUB, EVENT_TIME - 100, NOW
    )
    idp_events.save_event(older)
    run(kc, key)

    assert "email_deliverable" not in kc.user_rep["attributes"]


def test_event_arriving_during_processing_runs_right_after() -> None:
    kc = FakeKeycloak()
    first = idp_events.new_record(
        idp_events.ACTION_EMAIL_DISABLED, "apple", APPLE_SUB, EVENT_TIME, NOW
    )
    key = idp_events.save_event(first)
    original = kc.handle

    async def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT" and kc.calls().count(("PUT", USER_PATH)) == 0:
            newer = idp_events.new_record(
                idp_events.ACTION_EMAIL_ENABLED, "apple", APPLE_SUB, EVENT_TIME + 5, NOW
            )
            idp_events.save_event(newer)
            await idp_events.process_event(key)
        return await original(request)

    async def go() -> None:
        transport = httpx.MockTransport(handle)
        async with httpx.AsyncClient(transport=transport) as client:
            await idp_events.process_event(key, client, NOW)

    asyncio.run(go())

    assert "email_deliverable" not in kc.user_rep["attributes"]
    assert stored(key)["action"] == "email_enabled"
    assert stored(key)["status"] == "done"
