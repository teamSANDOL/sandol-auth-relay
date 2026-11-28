"""앱 밖(카카오·Apple)에서 시작한 연동 해제·계정 소멸 이벤트를 처리하는 모듈입니다.

웹훅에서 서명을 검증한 이벤트를 디스크에 저장한 뒤 Keycloak Admin API로 처리한다.

처리 규칙
- 연동 해제·계정 소멸: 사용자에게 다른 로그인 수단(비밀번호·패스키 또는 다른 IdP)이
  있으면 그 IdP 연동만 지우고 세션을 모두 끊는다. 없으면 사용자를 지운다. 사용자를
  지우면 Keycloak user-deletion 확장이 발동해 기존 탈퇴 수신·후속 처리로 이어진다.
- Apple 이메일 전달 끔/켬: 사용자 속성 email_deliverable=false 설정 / 속성 삭제.
- Keycloak 호출이 하나라도 실패하면 아무것도 바꾸지 않고 일시 오류로 본다(fail-closed).
  매일 01:00 KST에 재시도하고, 받은 지 7일이 지나도 실패하면 최종 실패로 확정한다.
- 사용자가 이벤트 시각보다 뒤에 만들어졌거나 다시 연동했으면(카카오: 현재 연결 상태 조회,
  Apple: 이벤트 뒤 시작된 세션) 건드리지 않는다. Apple 단독 사용자 삭제는 이벤트 뒤
  30분 안에만 하고, 그 뒤에는 최종 실패(수동 확인)로 남긴다.
- 처리한 이벤트는 done으로 남겨 같은·더 오래된 이벤트 재전송을 무시한다.

근거 문서
- 카카오: https://developers.kakao.com/docs/latest/ko/kakaologin/callback
- Apple: https://developer.apple.com/documentation/signinwithapple/processing-changes-for-sign-in-with-apple-accounts
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import time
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
# 처리를 끝낸 이벤트. 지우지 않고 남겨 같은 이벤트·더 오래된 이벤트 재전송을 무시한다
STATUS_DONE = "done"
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
# 어드민 키 사용자 정보 조회: 앱에 연결된 사용자만 200, 아니면 -101/-103
# https://developers.kakao.com/docs/latest/ko/kakaologin/rest-api (사용자 정보 조회)
# https://developers.kakao.com/docs/latest/ko/kakaologin/trouble-shooting (에러 코드)
KAKAO_USER_URL = "https://kapi.kakao.com/v2/user/me"
KAKAO_NOT_CONNECTED_CODES = frozenset({-101, -103})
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
JWKS_REFRESH_COOLDOWN_SECONDS = 60
CLOCK_SKEW_SECONDS = 60
# Apple은 연동 상태를 조회할 API가 없다. 단독 Apple 사용자 삭제는 이벤트 직후에만 하고
# 그 뒤에는 재연동 여부를 알 수 없으므로 지우지 않고 최종 실패(수동 확인)로 남긴다
APPLE_DELETE_WINDOW = timedelta(minutes=30)


class CooldownJWKClient(jwt.PyJWKClient):
    """모르는 kid로 공개키를 다시 받는 일을 쿨다운마다 한 번으로 줄인다.

    PyJWKClient는 모르는 kid마다 공개키 목록을 다시 받아 위조 요청으로 조회 폭주와
    제공자 차단을 부를 수 있다. 쿨다운 중이면 연결 오류로 알려 503(재전송 요청)으로
    응답하게 한다. 키 교체 직후의 정상 이벤트도 다시 받으면 처리된다.
    """

    _refreshed_at = float("-inf")

    def get_signing_key(self, kid: str) -> jwt.PyJWK:
        """캐시에서 kid를 찾고, 없으면 쿨다운이 지났을 때만 다시 받는다."""
        key = self.match_kid(self.get_signing_keys(), kid)
        if key is not None:
            return key
        if time.monotonic() - self._refreshed_at < JWKS_REFRESH_COOLDOWN_SECONDS:
            raise jwt.PyJWKClientConnectionError("jwks refresh cooldown")
        self._refreshed_at = time.monotonic()
        key = self.match_kid(self.get_signing_keys(refresh=True), kid)
        if key is None:
            raise jwt.PyJWKClientError("unknown kid")
        return key


kakao_jwks = CooldownJWKClient(
    KAKAO_JWKS_URL, lifespan=JWKS_CACHE_SECONDS, timeout=JWKS_TIMEOUT_SECONDS
)
apple_jwks = CooldownJWKClient(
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


class ProcessingError(Exception):
    """처리 실패. code는 저장·로그용 오류 코드(값·토큰 없음), final이면 재시도 안 함."""

    def __init__(self, code: str, final: bool = False) -> None:
        """오류 코드와 최종 실패 여부를 담는다."""
        super().__init__(code)
        self.code = code
        self.final = final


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


def _should_store(old: dict[str, Any] | None, new: dict[str, Any]) -> bool:
    """새 이벤트를 저장할지 정한다."""
    if old is None:
        return True
    if old["status"] == STATUS_PENDING:
        # 대기 중인 연동 해제와 겹치면 중복으로 본다. 이메일은 마지막 상태만 의미가 있다
        return new["action"] != ACTION_UNLINK and new["event_time"] >= old["event_time"]
    # 처리했거나 최종 실패한 건 뒤에 일어난 이벤트만 새로 처리한다(재전송·과거 이벤트 무시)
    return new["event_time"] > old["event_time"]


def save_event(record: dict[str, Any]) -> str:
    """레코드를 저장하고 키를 돌려준다(사용자·종류별 한 건, 재전송 멱등)."""
    kind = "unlink" if record["action"] == ACTION_UNLINK else "email"
    key = f"{record['alias']}:{kind}:{record['idp_user_id']}"
    with open_events_store() as cache, cache.transact():
        if _should_store(cache.get(key), record):
            cache.set(key, record)
    return key


async def _send(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    ok: tuple[int, ...] = (200, 204),
    **kwargs: Any,
) -> httpx.Response:
    """요청을 보내고 ok가 아닌 상태 코드는 ProcessingError로 바꾼다."""
    try:
        response = await client.request(method, url, **kwargs)
    except httpx.HTTPError as e:
        raise ProcessingError("kc_network_error") from e
    if response.status_code not in ok:
        raise ProcessingError(f"kc_http_{response.status_code}")
    return response


def _json(response: httpx.Response, kind: type) -> Any:
    """응답 JSON을 꺼내고 형식(list/dict)을 확인한다."""
    try:
        body = response.json()
    except ValueError as e:
        raise ProcessingError("kc_bad_response") from e
    if not isinstance(body, kind):
        raise ProcessingError("kc_bad_response")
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
            raise ProcessingError("kc_not_configured")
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
            raise ProcessingError("kc_bad_response")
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
            raise ProcessingError("multiple_users")
        return users[0] if users else None


def _user_path(user: dict[str, Any]) -> str:
    return f"/users/{quote(str(user['id']), safe='')}"


async def _kakao_connected(client: httpx.AsyncClient, kakao_id: str) -> bool:
    """카카오에 지금 앱과 연결된 사용자인지 묻는다. 알 수 없으면 오류로 본다."""
    if not Config.KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY:
        raise ProcessingError("kakao_not_configured")
    try:
        response = await client.get(
            KAKAO_USER_URL,
            params={"target_id_type": "user_id", "target_id": kakao_id},
            headers={
                "Authorization": f"KakaoAK {Config.KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY}"
            },
        )
    except httpx.HTTPError as e:
        raise ProcessingError("kakao_network_error") from e
    if response.status_code == httpx.codes.OK:
        return True
    try:
        code = response.json().get("code")
    except (ValueError, AttributeError):
        code = None
    if code in KAKAO_NOT_CONNECTED_CODES:
        return False
    raise ProcessingError(
        f"kakao_{code}"
        if isinstance(code, int)
        else f"kakao_http_{response.status_code}"
    )


async def _relinked(admin: KeycloakAdmin, record: dict[str, Any], path: str) -> bool:
    """이벤트 뒤에 다시 연동했는지 본다. Keycloak 연동에는 만든 시각이 없다.

    카카오는 현재 연결 상태를 직접 묻는다. Apple은 조회 API가 없어 이벤트 뒤에
    시작된 Keycloak 세션(재로그인 흔적)이 있으면 재연동으로 본다.
    """
    if record["alias"] == Config.KC_KAKAO_IDP_ALIAS:
        return await _kakao_connected(admin.client, record["idp_user_id"])
    sessions = _json(await admin.call("GET", f"{path}/sessions"), list)
    event_ms = record["event_time"] * 1000
    return any((s.get("start") or 0) > event_ms for s in sessions)


async def _unlink(admin: KeycloakAdmin, record: dict[str, Any], now: datetime) -> str:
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
    if await _relinked(admin, record, path):
        return "relinked"
    has_other_login = any(
        link.get("identityProvider") != alias for link in links
    ) or any(c.get("type") in LOGIN_CREDENTIAL_TYPES for c in credentials)
    if has_other_login:
        # 세션을 먼저 끊는다. 연동을 먼저 지우면 실패 후 재시도에서 사용자를 못 찾는다.
        # Admin API는 세션별 로그인 IdP를 알려 주지 않아 사용자 세션을 모두 끊는다
        await admin.call("POST", f"{path}/logout", ok=(204,))
        link_path = f"{path}/federated-identity/{quote(alias, safe='')}"
        await admin.call("DELETE", link_path, ok=(204, 404))
        return "link_removed"
    event_at = datetime.fromtimestamp(record["event_time"], timezone.utc)
    if alias != Config.KC_KAKAO_IDP_ALIAS and now - event_at > APPLE_DELETE_WINDOW:
        raise ProcessingError("manual_review", final=True)
    await admin.call("DELETE", path, ok=(204, 404))
    return "user_deleted"


async def _set_email_flag(
    admin: KeycloakAdmin, record: dict[str, Any], _now: datetime
) -> str:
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
        raise ProcessingError("attribute_not_saved")
    return "email_flag_updated"


ACTIONS = {
    ACTION_UNLINK: _unlink,
    ACTION_EMAIL_DISABLED: _set_email_flag,
    ACTION_EMAIL_ENABLED: _set_email_flag,
}

# 같은 건을 동시에 처리하지 않는다 (uvicorn 단일 프로세스 전제, 탈퇴 후속 처리와 같음)
_in_progress: set[str] = set()
# 처리 중에 새 이벤트가 와서 끝난 뒤 한 번 더 돌려야 하는 키
_rerun: set[str] = set()


async def process_event(
    key: str, client: httpx.AsyncClient | None = None, now: datetime | None = None
) -> None:
    """저장된 이벤트 한 건을 처리한다. 예외를 밖으로 내보내지 않는다."""
    if key in _in_progress:
        _rerun.add(key)
        return
    _in_progress.add(key)
    try:
        async with _http_client(client) as http:
            while True:
                _rerun.discard(key)
                await _process(key, http, now or datetime.now(timezone.utc))
                if key not in _rerun:
                    break
    except Exception as e:
        # 예외 메시지·traceback에 식별자가 섞일 수 있어 종류만 남긴다
        logger.error("idp_event: processing crashed (error=%s)", type(e).__name__)
    finally:
        _in_progress.discard(key)


async def _process(key: str, client: httpx.AsyncClient, now: datetime) -> None:
    with open_events_store() as cache:
        record = cache.get(key)
    if record is None or record["status"] != STATUS_PENDING:
        return
    who = f"{record['alias']}:{mask_user_id(record['idp_user_id'])}"
    try:
        admin = await KeycloakAdmin.login(client)
        result = await ACTIONS[record["action"]](admin, record, now)
    except ProcessingError as e:
        _keep_for_retry(key, record, e, now)
        return
    except Exception as e:
        # 예상 못 한 응답 형식 등도 기한(7일) 안에서 재시도한다. 메시지엔 식별자가 섞일 수 있다
        logger.error("idp_event: action crashed (error=%s)", type(e).__name__)
        _keep_for_retry(key, record, ProcessingError("unexpected_error"), now)
        return
    done = {**record, "status": STATUS_DONE, "last_error": None}
    _replace_if_unchanged(key, record, done)
    logger.info(
        "idp_event: done (action=%s, user=%s, result=%s)",
        record["action"],
        who,
        result,
    )


def _replace_if_unchanged(
    key: str, record: dict[str, Any], updated: dict[str, Any]
) -> None:
    """처리 중에 새 이벤트로 바뀌지 않았을 때만 레코드를 바꾼다."""
    with open_events_store() as cache, cache.transact():
        if cache.get(key) == record:
            cache.set(key, updated)


def _keep_for_retry(
    key: str, record: dict[str, Any], error: ProcessingError, now: datetime
) -> None:
    """일시 오류를 기록한다. 받은 지 7일이 지났거나 final이면 최종 실패로 확정한다."""
    code = error.code
    who = f"{record['alias']}:{mask_user_id(record['idp_user_id'])}"
    received_at = datetime.fromisoformat(record["received_at"])
    expired = error.final or now - received_at >= RETRY_WINDOW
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
    """처리를 기다리는 모든 이벤트를 다시 처리한다."""
    with open_events_store() as cache:
        keys = [
            key
            for key in list(cache.iterkeys())
            if (cache.get(key) or {}).get("status") == STATUS_PENDING
        ]
    async with _http_client(client) as http:
        for key in keys:
            await process_event(key, http, now)
    logger.info("idp_event: daily retry done (count=%s)", len(keys))
