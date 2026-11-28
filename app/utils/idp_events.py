"""앱 밖(카카오·Apple)에서 시작한 연동 해제·계정 소멸 이벤트를 처리하는 모듈입니다.

웹훅에서 서명을 검증한 이벤트를 디스크에 저장한 뒤 Keycloak Admin API로 처리한다.

처리 규칙
- 연동 해제·계정 소멸: 사용자에게 다른 로그인 수단(비밀번호·패스키 또는 다른 IdP)이
  있으면 그 IdP 연동만 지우고 세션을 모두 끊는다. 없으면 사용자를 지운다. 사용자를
  지우면 Keycloak user-deletion 확장이 발동해 기존 탈퇴 수신·후속 처리로 이어진다.
- Apple 이메일 전달 끔/켬: 사용자 속성 email_deliverable=false 설정 / 속성 삭제.
- Keycloak 호출이 하나라도 실패하면 아무것도 바꾸지 않고 일시 오류로 본다(fail-closed).
  매일 01:00 KST에 재시도하고, 받은 지 7일이 지나도 실패하면 최종 실패로 확정한다.
- 사용자가 이벤트 시각보다 뒤에 만들어졌으면 재가입으로 보고 건드리지 않는다.

근거 문서
- 카카오: https://developers.kakao.com/docs/latest/ko/kakaologin/callback
- Apple: https://developer.apple.com/documentation/signinwithapple/processing-changes-for-sign-in-with-apple-accounts
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from typing import Any
from urllib.parse import quote

from diskcache import Cache
import httpx
import jwt

from app.config import Config, logger
from app.utils.account_deletion import SQLITE_SYNCHRONOUS_FULL
from app.utils.account_deletion_followup import RETRY_WINDOW, _http_client
from app.utils.kakao_webhook import mask_user_id

ACTION_UNLINK = "unlink"
ACTION_EMAIL_DISABLED = "email_disabled"
ACTION_EMAIL_ENABLED = "email_enabled"
STATUS_PENDING = "pending"
STATUS_FAILED = "failed"
EMAIL_ATTRIBUTE = "email_deliverable"
# 이 자격 증명이 있으면 IdP 없이도 로그인할 수 있다고 본다(OTP는 단독 로그인 불가)
LOGIN_CREDENTIAL_TYPES = frozenset({"password", "webauthn-passwordless"})

KAKAO_ISSUER = "https://kauth.kakao.com"
KAKAO_JWKS_URL = "https://kauth.kakao.com/.well-known/jwks.json"
KAKAO_SET_TYPE = "secevent+jwt"
# 연동이 끊긴 것으로 보는 카카오 이벤트(user-unlinked는 reason과 무관하게 연결 해제)
KAKAO_UNLINK_EVENTS = frozenset(
    {
        "https://schemas.openid.net/secevent/oauth/event-type/user-unlinked",
        "https://schemas.openid.net/secevent/risc/event-type/account-purged",
    }
)
APPLE_ISSUER = "https://appleid.apple.com"
APPLE_JWKS_URL = "https://appleid.apple.com/auth/keys"
APPLE_ACTIONS = {
    "consent-revoked": ACTION_UNLINK,
    "account-deleted": ACTION_UNLINK,
    "email-disabled": ACTION_EMAIL_DISABLED,
    "email-enabled": ACTION_EMAIL_ENABLED,
}
# 카카오는 3초 안에 응답을 받아야 하므로 공개키 조회는 2초에서 끊는다
JWKS_TIMEOUT_SECONDS = 2
JWKS_CACHE_SECONDS = 3600
CLOCK_SKEW_SECONDS = 60

# 공개키는 캐시하고, 모르는 kid가 오면 PyJWKClient가 한 번 다시 받아 온다
kakao_jwks = jwt.PyJWKClient(
    KAKAO_JWKS_URL, lifespan=JWKS_CACHE_SECONDS, timeout=JWKS_TIMEOUT_SECONDS
)
apple_jwks = jwt.PyJWKClient(
    APPLE_JWKS_URL, lifespan=JWKS_CACHE_SECONDS, timeout=JWKS_TIMEOUT_SECONDS
)


class EventRejectedError(Exception):
    """서명·발급자·대상·형식 검증 실패. err는 RFC 8935 오류 코드다."""

    def __init__(self, err: str) -> None:
        """오류 코드를 담는다."""
        super().__init__(err)
        self.err = err


class EventUnavailableError(Exception):
    """공개키 조회 실패·설정 누락처럼 다시 보내면 받을 수 있는 오류."""


class KeycloakError(Exception):
    """Keycloak 호출 실패. code는 저장·로그용 오류 코드다(값·토큰 없음)."""

    def __init__(self, code: str) -> None:
        """오류 코드를 담는다."""
        super().__init__(code)
        self.code = code


def verify_token(
    token: str,
    jwks: jwt.PyJWKClient,
    issuer: str,
    audiences: list[str],
    typ: str | None = None,
) -> dict[str, Any]:
    """서명(RS256)·iss·aud를 검증하고 클레임을 돌려준다. 네트워크를 쓰므로 스레드에서 부른다."""
    audiences = [audience for audience in audiences if audience]
    if not audiences:
        raise EventUnavailableError("audience_not_configured")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as e:
        raise EventRejectedError("invalid_request") from e
    if typ is not None and header.get("typ") != typ:
        raise EventRejectedError("invalid_request")
    try:
        key = jwks.get_signing_key_from_jwt(token).key
    except jwt.PyJWKClientConnectionError as e:
        raise EventUnavailableError("jwks_unreachable") from e
    except jwt.PyJWTError as e:
        raise EventRejectedError("invalid_key") from e
    try:
        return jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            audience=audiences,
            issuer=issuer,
            leeway=CLOCK_SKEW_SECONDS,
            options={"require": ["iss", "aud", "iat"]},
        )
    except jwt.InvalidSignatureError as e:
        raise EventRejectedError("invalid_key") from e
    except jwt.InvalidIssuerError as e:
        raise EventRejectedError("invalid_issuer") from e
    except jwt.InvalidAudienceError as e:
        raise EventRejectedError("invalid_audience") from e
    except jwt.PyJWTError as e:
        raise EventRejectedError("invalid_request") from e


def _event_time(claimed: Any, issued_at: int) -> int:
    """이벤트 시각(초). 없거나 iat보다 크면(밀리초 등) iat를 쓴다."""
    if isinstance(claimed, int) and claimed < issued_at:
        return claimed
    return issued_at


def kakao_records(token: str, now: datetime) -> list[dict[str, Any]]:
    """카카오 계정 상태 변경 SET을 검증하고 처리할 레코드를 돌려준다."""
    claims = verify_token(
        token, kakao_jwks, KAKAO_ISSUER, [Config.KAKAO_REST_API_KEY], KAKAO_SET_TYPE
    )
    app_id = Config.KAKAO_BOT_APP_ID
    if app_id and str(claims.get("app_id")) != app_id:
        raise EventRejectedError("invalid_audience")
    events = claims.get("events")
    sub = claims.get("sub")
    if not isinstance(events, dict) or not sub:
        raise EventRejectedError("invalid_request")
    if not KAKAO_UNLINK_EVENTS & events.keys():
        return []
    event_time = _event_time(claims.get("toe"), claims["iat"])
    alias = Config.KC_KAKAO_IDP_ALIAS
    return [new_record(ACTION_UNLINK, alias, str(sub), event_time, now)]


def apple_records(token: str, now: datetime) -> list[dict[str, Any]]:
    """Apple 서버 알림을 검증하고 처리할 레코드를 돌려준다."""
    claims = verify_token(token, apple_jwks, APPLE_ISSUER, Config.APPLE_CLIENT_IDS)
    events = claims.get("events")
    if isinstance(events, str):
        # 문서 예시는 객체지만 JSON 문자열로 오는 경우도 받는다
        try:
            events = json.loads(events)
        except ValueError as e:
            raise EventRejectedError("invalid_request") from e
    if not isinstance(events, dict) or not events.get("sub"):
        raise EventRejectedError("invalid_request")
    action = APPLE_ACTIONS.get(events.get("type"))
    if action is None:
        return []
    event_time = _event_time(events.get("event_time"), claims["iat"])
    alias = Config.KC_APPLE_IDP_ALIAS
    return [new_record(action, alias, str(events["sub"]), event_time, now)]


def new_record(
    action: str, alias: str, idp_user_id: str, event_time: int, now: datetime
) -> dict[str, Any]:
    """저장할 이벤트 레코드를 만든다."""
    return {
        "action": action,
        "alias": alias,
        "idp_user_id": idp_user_id,
        "event_time": event_time,
        "received_at": now.isoformat(),
        "status": STATUS_PENDING,
        "attempts": 0,
        "last_error": None,
    }


def open_events_store() -> Cache:
    """이벤트 저장소를 연다. 탈퇴 정보 저장소 볼륨 안의 하위 폴더를 쓴다."""
    return Cache(
        os.path.join(Config.DELETION_STORE_DIR, "idp-events"),
        eviction_policy="none",
        sqlite_synchronous=SQLITE_SYNCHRONOUS_FULL,
    )


def save_event(record: dict[str, Any]) -> str:
    """레코드를 저장하고 키를 돌려준다.

    연동 해제는 사용자당 한 건만 둔다(웹훅 중복·재전송 멱등). 이메일 전달 설정은
    마지막 상태만 의미가 있으므로 이벤트 시각이 더 늦은 것으로 바꾼다.
    """
    kind = "unlink" if record["action"] == ACTION_UNLINK else "email"
    key = f"{record['alias']}:{kind}:{record['idp_user_id']}"
    with open_events_store() as cache, cache.transact():
        if kind == "unlink":
            cache.add(key, record)
        else:
            old = cache.get(key)
            if old is None or old["event_time"] <= record["event_time"]:
                cache.set(key, record)
    return key


async def _send(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    ok: tuple[int, ...] = (200, 204),
    **kwargs: Any,
) -> httpx.Response:
    """요청을 보내고 ok가 아닌 상태 코드는 KeycloakError로 바꾼다."""
    try:
        response = await client.request(method, url, **kwargs)
    except httpx.HTTPError as e:
        raise KeycloakError("kc_network_error") from e
    if response.status_code not in ok:
        raise KeycloakError(f"kc_http_{response.status_code}")
    return response


def _json(response: httpx.Response, kind: type) -> Any:
    """응답 JSON을 꺼내고 형식(list/dict)을 확인한다."""
    try:
        body = response.json()
    except ValueError as e:
        raise KeycloakError("kc_bad_response") from e
    if not isinstance(body, kind):
        raise KeycloakError("kc_bad_response")
    return body


class KeycloakAdmin:
    """서비스 계정 토큰으로 realm Admin API를 부른다."""

    def __init__(self, client: httpx.AsyncClient, token: str) -> None:
        """HTTP 클라이언트와 액세스 토큰을 받는다."""
        self.client = client
        self.headers = {"Authorization": f"Bearer {token}"}
        realm = quote(Config.KC_ADMIN_REALM, safe="")
        self.base = f"{Config.KC_ADMIN_URL}/admin/realms/{realm}"

    @classmethod
    async def login(cls, client: httpx.AsyncClient) -> KeycloakAdmin:
        """client credentials로 토큰을 받는다."""
        if not (Config.KC_ADMIN_CLIENT_ID and Config.KC_ADMIN_CLIENT_SECRET):
            raise KeycloakError("kc_not_configured")
        realm = quote(Config.KC_ADMIN_REALM, safe="")
        response = await _send(
            client,
            "POST",
            f"{Config.KC_ADMIN_URL}/realms/{realm}/protocol/openid-connect/token",
            ok=(200,),
            data={
                "grant_type": "client_credentials",
                "client_id": Config.KC_ADMIN_CLIENT_ID,
                "client_secret": Config.KC_ADMIN_CLIENT_SECRET,
            },
        )
        token = _json(response, dict).get("access_token")
        if not isinstance(token, str):
            raise KeycloakError("kc_bad_response")
        return cls(client, token)

    async def call(
        self, method: str, path: str, ok: tuple[int, ...] = (200, 204), **kwargs: Any
    ) -> httpx.Response:
        """realm Admin API 경로를 부른다."""
        return await _send(
            self.client, method, self.base + path, ok, headers=self.headers, **kwargs
        )

    async def find_user(self, alias: str, idp_user_id: str) -> dict[str, Any] | None:
        """IdP 연동으로 사용자를 찾는다. 여러 명이면 고르지 않고 오류로 본다."""
        response = await self.call(
            "GET", "/users", params={"idpAlias": alias, "idpUserId": idp_user_id}
        )
        users = _json(response, list)
        if len(users) > 1:
            raise KeycloakError("multiple_users")
        return users[0] if users else None


def _user_path(user: dict[str, Any]) -> str:
    return f"/users/{quote(str(user['id']), safe='')}"


async def _unlink(admin: KeycloakAdmin, record: dict[str, Any]) -> str:
    """다른 로그인 수단이 있으면 연동만, 없으면 사용자를 지운다."""
    alias = record["alias"]
    user = await admin.find_user(alias, record["idp_user_id"])
    if user is None:
        return "not_linked"
    if (user.get("createdTimestamp") or 0) > record["event_time"] * 1000:
        return "stale_event"
    path = _user_path(user)
    links = _json(await admin.call("GET", f"{path}/federated-identity"), list)
    credentials = _json(await admin.call("GET", f"{path}/credentials"), list)
    has_other_login = any(
        link.get("identityProvider") != alias for link in links
    ) or any(c.get("type") in LOGIN_CREDENTIAL_TYPES for c in credentials)
    if has_other_login:
        link_path = f"{path}/federated-identity/{quote(alias, safe='')}"
        await admin.call("DELETE", link_path, ok=(204, 404))
        # Admin API는 세션별 로그인 IdP를 알려 주지 않아 사용자 세션을 모두 끊는다
        await admin.call("POST", f"{path}/logout", ok=(204,))
        return "link_removed"
    await admin.call("DELETE", path, ok=(204, 404))
    return "user_deleted"


async def _set_email_flag(admin: KeycloakAdmin, record: dict[str, Any]) -> str:
    """email_deliverable 속성을 바꾼다. 다른 속성은 그대로 둔다."""
    user = await admin.find_user(record["alias"], record["idp_user_id"])
    if user is None:
        return "not_linked"
    path = _user_path(user)
    rep = _json(await admin.call("GET", path), dict)
    attributes = dict(rep.get("attributes") or {})
    expected = ["false"] if record["action"] == ACTION_EMAIL_DISABLED else None
    if expected is None:
        attributes.pop(EMAIL_ATTRIBUTE, None)
    else:
        attributes[EMAIL_ATTRIBUTE] = expected
    # attributes를 보내면 빠진 속성은 지워지므로 받은 표현 전체를 돌려보낸다
    await admin.call("PUT", path, json={**rep, "attributes": attributes})
    saved = _json(await admin.call("GET", path), dict).get("attributes") or {}
    if saved.get(EMAIL_ATTRIBUTE) != expected:
        # 사용자 프로필에 속성이 없으면 Keycloak이 조용히 버린다
        raise KeycloakError("attribute_not_saved")
    return "email_flag_updated"


ACTIONS = {
    ACTION_UNLINK: _unlink,
    ACTION_EMAIL_DISABLED: _set_email_flag,
    ACTION_EMAIL_ENABLED: _set_email_flag,
}

# 같은 건을 동시에 처리하지 않는다 (uvicorn 단일 프로세스 전제, 탈퇴 후속 처리와 같음)
_in_progress: set[str] = set()


async def process_event(
    key: str, client: httpx.AsyncClient | None = None, now: datetime | None = None
) -> None:
    """저장된 이벤트 한 건을 처리한다. 예외를 밖으로 내보내지 않는다."""
    if key in _in_progress:
        return
    _in_progress.add(key)
    try:
        async with _http_client(client) as http:
            await _process(key, http, now or datetime.now(timezone.utc))
    except Exception as e:
        # 예외 메시지·traceback에 식별자가 섞일 수 있어 종류만 남긴다
        logger.error("idp_event: processing crashed (error=%s)", type(e).__name__)
    finally:
        _in_progress.discard(key)


async def _process(key: str, client: httpx.AsyncClient, now: datetime) -> None:
    with open_events_store() as cache:
        record = cache.get(key)
    if record is None or record["status"] == STATUS_FAILED:
        return
    who = f"{record['alias']}:{mask_user_id(record['idp_user_id'])}"
    try:
        admin = await KeycloakAdmin.login(client)
        result = await ACTIONS[record["action"]](admin, record)
    except KeycloakError as e:
        _keep_for_retry(key, record, e.code, now, who)
        return
    except Exception as e:
        # 예상 못 한 응답 형식 등도 기한(7일) 안에서 재시도한다. 메시지엔 식별자가 섞일 수 있다
        logger.error("idp_event: action crashed (error=%s)", type(e).__name__)
        _keep_for_retry(key, record, "unexpected_error", now, who)
        return
    _replace_if_unchanged(key, record, None)
    logger.info(
        "idp_event: done (action=%s, user=%s, result=%s)",
        record["action"],
        who,
        result,
    )


def _replace_if_unchanged(
    key: str, record: dict[str, Any], updated: dict[str, Any] | None
) -> None:
    """처리 중에 새 이벤트로 바뀌지 않았을 때만 레코드를 바꾸거나 지운다."""
    with open_events_store() as cache, cache.transact():
        if cache.get(key) != record:
            return
        if updated is None:
            cache.delete(key)
        else:
            cache.set(key, updated)


def _keep_for_retry(
    key: str, record: dict[str, Any], code: str, now: datetime, who: str
) -> None:
    """일시 오류를 기록한다. 받은 지 7일이 지났으면 최종 실패로 확정한다."""
    received_at = datetime.fromisoformat(record["received_at"])
    expired = now - received_at >= RETRY_WINDOW
    updated = {
        **record,
        "attempts": record["attempts"] + 1,
        "last_error": code,
        "status": STATUS_FAILED if expired else STATUS_PENDING,
    }
    _replace_if_unchanged(key, record, updated)
    if expired:
        logger.error(
            "idp_event: final failure (action=%s, user=%s, error=%s)",
            record["action"],
            who,
            code,
        )
    else:
        logger.warning(
            "idp_event: will retry (action=%s, user=%s, error=%s)",
            record["action"],
            who,
            code,
        )


async def retry_pending_events(
    client: httpx.AsyncClient | None = None, now: datetime | None = None
) -> None:
    """최종 실패가 아닌 모든 이벤트를 다시 처리한다."""
    with open_events_store() as cache:
        keys = [
            key
            for key in list(cache.iterkeys())
            if (cache.get(key) or {}).get("status") != STATUS_FAILED
        ]
    async with _http_client(client) as http:
        for key in keys:
            await process_event(key, http, now)
    logger.info("idp_event: daily retry done (count=%s)", len(keys))
