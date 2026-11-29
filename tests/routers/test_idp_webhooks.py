import json
import logging
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import jwt
import pytest

from app.config import Config
from app.routers import webhook as webhook_router
from app.utils import idp_events, kakao_webhook
from main import app

KAKAO_REST_KEY = "kakao-rest-api-key"
APPLE_CLIENT = "kr.sandori.app"
KAKAO_ID = "4001234567"
APPLE_SUB = "001234.secretapplesub.0219"
ADMIN_KEY = "secret-kakao-admin-key"
NOW = 1764126000
USER_UNLINKED = "https://schemas.openid.net/secevent/oauth/event-type/user-unlinked"
PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeSigningKey:
    def __init__(self, key: Any) -> None:
        self.key = key


class FakeJwks:
    """PyJWKClient 대신 고정 공개키를 돌려주거나 지정한 예외를 낸다."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error

    def get_signing_key_from_jwt(self, _token: str) -> FakeSigningKey:
        if self.error is not None:
            raise self.error
        return FakeSigningKey(PRIVATE_KEY.public_key())


def kakao_set(
    events: dict[str, Any] | None = None,
    key: Any = PRIVATE_KEY,
    typ: str = "secevent+jwt",
    **overrides: Any,
) -> str:
    claims = {
        "iss": "https://kauth.kakao.com",
        "aud": KAKAO_REST_KEY,
        "sub": KAKAO_ID,
        "iat": NOW,
        "toe": NOW - 5,
        "jti": "jti-1",
        "txm": "txm-1",
        "app_id": "123456",
        "events": events
        if events is not None
        else {
            USER_UNLINKED: {
                "subject": {"subject_type": "iss-sub", "sub": KAKAO_ID},
                "reason": "UNLINK_FROM_APPS",
            }
        },
        **overrides,
    }
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1", "typ": typ})


def apple_jwt(events: Any, key: Any = PRIVATE_KEY, **overrides: Any) -> str:
    claims = {
        "iss": "https://appleid.apple.com",
        "aud": APPLE_CLIENT,
        "iat": NOW,
        "jti": "apple-jti-1",
        "events": events,
        **overrides,
    }
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "a1"})


def apple_event(event_type: str, **extra: Any) -> dict[str, Any]:
    return {"type": event_type, "sub": APPLE_SUB, "event_time": NOW - 5, **extra}


@pytest.fixture
def processed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[str]:
    monkeypatch.setattr(Config, "DELETION_STORE_DIR", str(tmp_path / "store"))
    monkeypatch.setattr(Config, "KAKAO_REST_API_KEY", KAKAO_REST_KEY)
    monkeypatch.setattr(Config, "KAKAO_BOT_APP_ID", "123456")
    monkeypatch.setattr(Config, "APPLE_CLIENT_IDS", [APPLE_CLIENT])
    monkeypatch.setattr(Config, "KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setattr(Config, "KAKAO_WEBHOOK_ALLOWED_ADMIN_KEYS", [])
    monkeypatch.setattr(Config, "KC_KAKAO_IDP_ALIAS", "Kakao")
    monkeypatch.setattr(Config, "KC_APPLE_IDP_ALIAS", "apple")
    monkeypatch.setattr(idp_events, "kakao_jwks", FakeJwks())
    monkeypatch.setattr(idp_events, "apple_jwks", FakeJwks())
    calls: list[str] = []

    async def fake_process(key: str) -> None:
        calls.append(key)

    monkeypatch.setattr(webhook_router, "process_event", fake_process)
    return calls


def stored() -> dict[str, Any]:
    with idp_events.open_events_store() as cache:
        return {key: cache.get(key) for key in cache.iterkeys()}


def post_set(token: str) -> Any:
    return TestClient(app).post(
        "/webhooks/kakao/account-status",
        content=token,
        headers={"Content-Type": "application/secevent+jwt"},
    )


def test_kakao_user_unlinked_is_stored_then_accepted(processed: list[str]) -> None:
    response = post_set(kakao_set())

    assert response.status_code == 202
    assert response.content == b""
    records = stored()
    assert list(records) == [f"Kakao:unlink:{KAKAO_ID}"]
    record = records[f"Kakao:unlink:{KAKAO_ID}"]
    assert record["action"] == "unlink"
    assert record["alias"] == "Kakao"
    assert record["idp_user_id"] == KAKAO_ID
    assert record["event_time"] == NOW - 5
    assert processed == [f"Kakao:unlink:{KAKAO_ID}"]


def test_kakao_account_purged_is_unlink(processed: list[str]) -> None:
    purged = "https://schemas.openid.net/secevent/risc/event-type/account-purged"
    response = post_set(kakao_set({purged: {"subject": {"sub": KAKAO_ID}}}))

    assert response.status_code == 202
    assert len(processed) == 1


def test_kakao_other_event_is_accepted_without_action(processed: list[str]) -> None:
    linked = "https://schemas.openid.net/secevent/oauth/event-type/user-linked"
    response = post_set(kakao_set({linked: {"subject": {"sub": KAKAO_ID}}}))

    assert response.status_code == 202
    assert stored() == {}
    assert processed == []


@pytest.mark.parametrize(
    ("token", "err"),
    [
        (kakao_set(key=OTHER_KEY), "invalid_key"),
        (kakao_set(iss="https://evil.example.com"), "invalid_issuer"),
        (kakao_set(aud="other-app-key"), "invalid_audience"),
        (kakao_set(app_id="999"), "invalid_audience"),
        (kakao_set(typ="JWT"), "invalid_request"),
        ("not-a-jwt", "invalid_request"),
        (kakao_set(events="broken"), "invalid_request"),
    ],
)
def test_kakao_invalid_set_is_rejected_with_rfc8935_body(
    processed: list[str], token: str, err: str
) -> None:
    response = post_set(token)

    assert response.status_code == 400
    assert response.headers["Content-Type"] == "application/json"
    assert response.json()["err"] == err
    assert "description" in response.json()
    assert stored() == {}
    assert processed == []


def test_kakao_jwks_unreachable_asks_for_resend(
    processed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    error = jwt.PyJWKClientConnectionError("down")
    monkeypatch.setattr(idp_events, "kakao_jwks", FakeJwks(error))

    response = post_set(kakao_set())

    assert response.status_code == 503
    assert stored() == {}


def test_kakao_unknown_kid_is_invalid_key(
    processed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        idp_events, "kakao_jwks", FakeJwks(jwt.PyJWKClientError("no key"))
    )

    response = post_set(kakao_set())

    assert response.status_code == 400
    assert response.json()["err"] == "invalid_key"


def test_kakao_rest_key_missing_fails_closed(
    processed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Config, "KAKAO_REST_API_KEY", "")

    response = post_set(kakao_set())

    assert response.status_code == 503
    assert stored() == {}


def test_storage_failure_is_not_acknowledged(
    processed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_record: dict[str, Any]) -> str:
        raise OSError("disk full")

    monkeypatch.setattr(webhook_router, "save_event", broken)

    assert post_set(kakao_set()).status_code == 503
    response = TestClient(app).post(
        "/webhooks/apple/notifications",
        json={"payload": apple_jwt(apple_event("consent-revoked"))},
    )
    assert response.status_code == 503
    assert processed == []


@pytest.mark.parametrize(
    ("event_type", "action", "kind"),
    [
        ("consent-revoked", "unlink", "unlink"),
        ("account-deleted", "unlink", "unlink"),
        ("email-disabled", "email_disabled", "email"),
        ("email-enabled", "email_enabled", "email"),
    ],
)
@pytest.mark.parametrize("as_string", [False, True])
def test_apple_notification_is_stored(
    processed: list[str], event_type: str, action: str, kind: str, as_string: bool
) -> None:
    event = apple_event(event_type)
    events: Any = json.dumps(event) if as_string else event

    response = TestClient(app).post(
        "/webhooks/apple/notifications", json={"payload": apple_jwt(events)}
    )

    assert response.status_code == 200
    key = f"apple:{kind}:{APPLE_SUB}"
    assert stored()[key]["action"] == action
    assert processed == [key]


def test_apple_event_time_in_milliseconds_falls_back_to_iat(
    processed: list[str],
) -> None:
    event = apple_event("consent-revoked", event_time=(NOW - 5) * 1000)

    TestClient(app).post(
        "/webhooks/apple/notifications", json={"payload": apple_jwt(event)}
    )

    assert stored()[f"apple:unlink:{APPLE_SUB}"]["event_time"] == NOW


@pytest.mark.parametrize(
    "body",
    [
        {"payload": apple_jwt(apple_event("consent-revoked"), aud="other.app")},
        {"payload": apple_jwt(apple_event("consent-revoked"), key=OTHER_KEY)},
        {"payload": apple_jwt(apple_event("consent-revoked"), iss="https://x.y")},
        {"payload": apple_jwt({"type": "consent-revoked"})},
        {"payload": 1},
        {},
    ],
)
def test_apple_invalid_notification_is_rejected(
    processed: list[str], body: dict[str, Any]
) -> None:
    response = TestClient(app).post("/webhooks/apple/notifications", json=body)

    assert response.status_code == 400
    assert stored() == {}


def test_apple_unknown_event_is_ignored(processed: list[str]) -> None:
    response = TestClient(app).post(
        "/webhooks/apple/notifications",
        json={"payload": apple_jwt(apple_event("something-new"))},
    )

    assert response.status_code == 200
    assert stored() == {}


def test_apple_audience_not_configured_fails_closed(
    processed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Config, "APPLE_CLIENT_IDS", [])

    response = TestClient(app).post(
        "/webhooks/apple/notifications",
        json={"payload": apple_jwt(apple_event("consent-revoked"))},
    )

    assert response.status_code == 503


def unlink(admin_key: str, **params: str) -> Any:
    return TestClient(app).post(
        "/webhooks/kakao/unlink",
        headers={"Authorization": f"KakaoAK {admin_key}"},
        data={
            "app_id": "123456",
            "user_id": KAKAO_ID,
            "referrer_type": "UNLINK_FROM_APPS",
            **params,
        },
    )


def test_kakao_unlink_webhook_is_stored_and_processed(processed: list[str]) -> None:
    response = unlink(ADMIN_KEY)

    assert response.status_code == 200
    key = f"Kakao:unlink:{KAKAO_ID}"
    assert stored()[key]["action"] == "unlink"
    assert processed == [key]


def test_kakao_unlink_webhook_and_set_for_same_user_are_one_record(
    processed: list[str],
) -> None:
    unlink(ADMIN_KEY)
    post_set(kakao_set())

    assert list(stored()) == [f"Kakao:unlink:{KAKAO_ID}"]


@pytest.mark.parametrize("admin_key", ["wrong-key", ADMIN_KEY + "x", ADMIN_KEY[:-1]])
def test_kakao_unlink_with_wrong_key_is_ignored(
    processed: list[str], admin_key: str
) -> None:
    response = unlink(admin_key)

    assert response.status_code == 200
    assert stored() == {}
    assert processed == []


def test_kakao_unlink_admin_key_uses_constant_time_compare(
    processed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    compared: list[tuple[bytes, bytes]] = []
    original = kakao_webhook.compare_digest

    def spy(a: bytes, b: bytes) -> bool:
        compared.append((a, b))
        return original(a, b)

    monkeypatch.setattr(kakao_webhook, "compare_digest", spy)

    unlink(ADMIN_KEY)

    assert compared


def test_webhook_logs_keep_no_identifiers(
    processed: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger="sandol-auth-relay-service"):
        post_set(kakao_set())
        TestClient(app).post(
            "/webhooks/apple/notifications",
            json={"payload": apple_jwt(apple_event("account-deleted"))},
        )
        unlink(ADMIN_KEY)

    for value in (KAKAO_ID, APPLE_SUB, ADMIN_KEY):
        assert value not in caplog.text


def test_oversized_body_is_rejected(processed: list[str]) -> None:
    padding = " " * (64 * 1024)
    kakao = post_set(kakao_set() + padding)
    apple = TestClient(app).post(
        "/webhooks/apple/notifications",
        content=json.dumps(
            {"payload": apple_jwt(apple_event("consent-revoked")), "pad": padding}
        ),
        headers={"Content-Type": "application/json"},
    )

    assert kakao.status_code == 400
    assert kakao.json()["err"] == "invalid_request"
    assert apple.status_code == 400
    assert stored() == {}


class CountingJwks(idp_events.CooldownJWKClient):
    def __init__(self) -> None:
        super().__init__("https://jwks.example.com/keys")
        self.fetches = 0

    def fetch_data(self) -> Any:
        self.fetches += 1
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(PRIVATE_KEY.public_key()))
        jwk_set = {"keys": [{**jwk, "kid": "k1", "use": "sig", "alg": "RS256"}]}
        # 실제 fetch_data처럼 성공한 조회를 캐시에 넣는다
        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(jwk_set)
        return jwk_set


def test_unknown_kid_refetches_jwks_at_most_once_per_cooldown() -> None:
    jwks = CountingJwks()
    assert jwks.get_signing_key("k1").key_id == "k1"
    assert jwks.fetches == 1

    with pytest.raises(jwt.PyJWKClientError):
        jwks.get_signing_key("unknown-1")
    assert jwks.fetches == 2
    for kid in ("unknown-2", "unknown-3", "k1-rotated"):
        with pytest.raises(jwt.PyJWKClientConnectionError):
            jwks.get_signing_key(kid)
    assert jwks.fetches == 2
    assert jwks.get_signing_key("k1").key_id == "k1"


def test_unknown_kid_during_cooldown_asks_for_resend(
    processed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cooling = jwt.PyJWKClientConnectionError("jwks refresh cooldown")
    monkeypatch.setattr(idp_events, "kakao_jwks", FakeJwks(cooling))

    assert post_set(kakao_set()).status_code == 503
