"""회원 탈퇴 후속 처리(Apple 토큰 폐기, 카카오 연결 해제, 앱 푸시 기기 삭제)를 담당하는 모듈입니다.

저장된 암호문을 풀어 provider별로 처리하고, 결과(성공/일시 오류/최종 실패)를
레코드에 남긴다. 평문 이메일·토큰은 저장하거나 로그에 남기지 않는다.

판정 기준 (docs/architecture.md "탈퇴 후속 처리"의 판정표와 같다)
- 성공: Apple 200·invalid_grant, 카카오 200·-101 (이미 폐기·해제된 경우 포함)
- 최종 실패: 다시 해도 안 되는 경우. Apple refresh_token·client_id 없음 /
  카카오 회원번호 없음, -2, -103
- 일시 오류: 그 밖의 모두. 네트워크 오류, 5xx, 429, 설정 누락·키 오류
  (invalid_client, -401 등 운영이 고치면 풀리는 것), Apple invalid_request
  (우리 코드 문제일 수 있어 7일 안에 고치면 살릴 수 있게), 처리 중 예상 못 한 예외.
  매일 재시도하고 받은 지 7일이 지나도 일시 오류면 최종 실패로 확정한다.
  received_at이 없거나 읽을 수 없으면 기한을 알 수 없으므로 바로 최종 실패로 확정한다.
- Apple·카카오 외 provider는 건너뛰고 WARNING 로그를 남긴다.
- handol-bff(한돌이 앱 서버)의 푸시 기기 삭제는 연동 계정과 상관없이 탈퇴한 모든 사용자에게
  한다. 2xx만 성공이고 그 밖은 모두 일시 오류다. HANDOL_BFF_INTERNAL_URL이 비면 건너뛴다.
"""

from __future__ import annotations

import asyncio
from base64 import urlsafe_b64encode
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager, nullcontext
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import time
from typing import Any
from urllib.parse import quote

from fastapi import HTTPException
import httpx
import jwt

from app.config import Config, logger
from app.utils.account_deletion import decrypt_payload, load_key, open_store
from app.utils.kc_admin import ProcessingError, user_deleted
from app.utils.security import canonical_json

RESULT_SUCCESS = "success"
RESULT_RETRY = "retry"
RESULT_FAILED = "failed"
STATUS_PENDING = "pending"
STATUS_FAILED = "failed"

RETRY_WINDOW = timedelta(days=7)
KST = timezone(timedelta(hours=9))
RETRY_HOUR_KST = 1
HTTP_TIMEOUT_SECONDS = 10.0

Outcome = tuple[str, str]
Handler = Callable[[httpx.AsyncClient, dict[str, Any]], Awaitable[Outcome]]

# 같은 건을 동시에 처리하지 않도록 처리 중인 키를 둔다 (uvicorn 단일 프로세스 전제)
# TODO: 워커를 여러 개 띄우면 프로세스 간 잠금이 필요하다
_in_progress: set[str] = set()
# 처리 중에 새 탈퇴 정보로 바뀌어 끝난 뒤 한 번 더 돌려야 하는 키
_rerun: set[str] = set()


def _json_field(response: httpx.Response, name: str) -> Any:
    """JSON 응답 본문에서 필드 하나를 꺼낸다. JSON이 아니면 None이다."""
    try:
        body = response.json()
    except ValueError:
        return None
    return body.get(name) if isinstance(body, dict) else None


APPLE_REVOKE_URL = "https://appleid.apple.com/auth/revoke"
APPLE_AUDIENCE = "https://appleid.apple.com"
APPLE_SECRET_TTL_SECONDS = 300
# ErrorResponse.error 허용 값. 그 밖의 값은 로그에 남기지 않고 http_{상태}로 바꾼다
APPLE_ERRORS = frozenset(
    {
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
    }
)


# 이미 폐기·해제된 것으로 보고 성공 처리하는 코드. 운영에서 눈에 띄도록 따로 로그를 남긴다
ALREADY_DONE_CODES = frozenset({"invalid_grant", "kakao_-101"})


def classify_apple(response: httpx.Response) -> Outcome:
    """Apple revoke 응답을 판정한다.

    200(폐기 성공 또는 이미 무효였던 토큰)과 invalid_grant(토큰이 이미 무효)만
    성공이고, 그 밖의 오류는 모두 일시 오류다.
    """
    if response.status_code == httpx.codes.OK:
        return RESULT_SUCCESS, "ok"
    error = _json_field(response, "error")
    code = error if error in APPLE_ERRORS else f"http_{response.status_code}"
    return (RESULT_SUCCESS if code in ALREADY_DONE_CODES else RESULT_RETRY), code


def make_apple_client_secret(client_id: str, now: datetime) -> str:
    """Apple revoke 요청용 client_secret(ES256 JWT)을 만든다.

    Args:
        client_id: 폐기할 토큰을 발급받은 App ID 또는 Services ID.
        now: 발급 시각.

    Returns:
        서명된 JWT 문자열.
    """
    with open(Config.APPLE_PRIVATE_KEY_PATH, encoding="utf-8") as key_file:
        private_key = key_file.read()
    issued_at = int(now.timestamp())
    claims = {
        "iss": Config.APPLE_TEAM_ID,
        "iat": issued_at,
        "exp": issued_at + APPLE_SECRET_TTL_SECONDS,
        "aud": APPLE_AUDIENCE,
        "sub": client_id,
    }
    return jwt.encode(
        claims, private_key, algorithm="ES256", headers={"kid": Config.APPLE_KEY_ID}
    )


async def revoke_apple(client: httpx.AsyncClient, identity: dict[str, Any]) -> Outcome:
    """Apple refresh token을 폐기하고 판정 결과를 돌려준다."""
    refresh_token = identity.get("refresh_token")
    client_id = identity.get("client_id")
    if not refresh_token:
        return RESULT_FAILED, "missing_refresh_token"
    if not client_id:
        return RESULT_FAILED, "missing_client_id"
    if not (
        Config.APPLE_TEAM_ID and Config.APPLE_KEY_ID and Config.APPLE_PRIVATE_KEY_PATH
    ):
        return RESULT_RETRY, "apple_not_configured"
    try:
        client_secret = make_apple_client_secret(client_id, datetime.now(timezone.utc))
    except (OSError, ValueError, jwt.PyJWTError):
        return RESULT_RETRY, "apple_key_invalid"

    try:
        response = await client.post(
            APPLE_REVOKE_URL,
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "token": refresh_token,
                "token_type_hint": "refresh_token",
            },
        )
    except httpx.HTTPError:
        return RESULT_RETRY, "network_error"

    return classify_apple(response)


KAKAO_UNLINK_URL = "https://kapi.kakao.com/v1/user/unlink"
# 판정 기준(아래 표에 없는 코드는 모두 일시 오류)
KAKAO_OUTCOMES = {
    "kakao_-101": RESULT_SUCCESS,  # 앱에 연결되지 않은 사용자 (이미 해제됨)
    "kakao_-2": RESULT_FAILED,  # 잘못된 파라미터(회원번호 형식 등)
    "kakao_-103": RESULT_FAILED,  # 휴면 또는 없는 카카오계정
}


def classify_kakao(response: httpx.Response) -> Outcome:
    """카카오 unlink 응답을 판정한다."""
    if response.status_code == httpx.codes.OK:
        return RESULT_SUCCESS, "ok"
    error_code = _json_field(response, "code")
    if isinstance(error_code, int):
        code = f"kakao_{error_code}"
    else:
        code = f"http_{response.status_code}"
    return KAKAO_OUTCOMES.get(code, RESULT_RETRY), code


async def unlink_kakao(client: httpx.AsyncClient, identity: dict[str, Any]) -> Outcome:
    """어드민 키로 카카오 연결을 끊고 판정 결과를 돌려준다."""
    target_id = identity.get("provider_user_id")
    if not target_id:
        return RESULT_FAILED, "missing_provider_user_id"
    if not Config.KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY:
        return RESULT_RETRY, "kakao_not_configured"

    try:
        response = await client.post(
            KAKAO_UNLINK_URL,
            headers={
                "Authorization": f"KakaoAK {Config.KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY}"
            },
            data={"target_id_type": "user_id", "target_id": str(target_id)},
        )
    except httpx.HTTPError:
        return RESULT_RETRY, "network_error"

    return classify_kakao(response)


HANDLERS: dict[str, Handler] = {
    "apple": revoke_apple,
    "kakao": unlink_kakao,
}


# 레코드 providers에 handol-bff 결과를 남길 때 쓰는 이름(연동 provider 이름과 겹치지 않는다)
BFF_RESULT_KEY = "handol_bff"


def sign_bff_deletion(user_id: str, ts: int) -> str:
    """handol-bff 내부 탈퇴 API의 서명을 만든다.

    handol-bff verify_relay_signature와 같은 계약이다(relay→chatbot 서명 형식에 aud="bff").
    """
    canonical = canonical_json(
        {"aud": "bff", "method": "DELETE", "sub": user_id, "ts": ts}
    )
    mac = hmac.new(
        Config.HANDOL_BFF_HMAC_SECRET.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    )
    return urlsafe_b64encode(mac.digest()).decode().rstrip("=")


async def delete_bff_devices(
    client: httpx.AsyncClient, identity: dict[str, Any]
) -> Outcome:
    """handol-bff에서 사용자의 푸시 기기 등록을 지우고 판정 결과를 돌려준다.

    BFF 쪽은 멱등(없어도 204)이라 최종 실패로 볼 응답이 없다. 401(비밀 불일치·시계 차이),
    503(BFF에 비밀 미설정) 모두 운영에서 고치면 풀리므로 일시 오류다.
    """
    if not Config.HANDOL_BFF_HMAC_SECRET:
        return RESULT_RETRY, "bff_not_configured"
    user_id = str(identity["user_id"])
    ts = int(time.time())
    try:
        response = await client.delete(
            f"{Config.HANDOL_BFF_INTERNAL_URL}/internal/users/{quote(user_id, safe='')}",
            headers={
                "X-Relay-Timestamp": str(ts),
                "X-Relay-Signature": sign_bff_deletion(user_id, ts),
            },
        )
    except httpx.HTTPError:
        return RESULT_RETRY, "network_error"
    if response.is_success:
        return RESULT_SUCCESS, "ok"
    return RESULT_RETRY, f"http_{response.status_code}"


def _http_client(
    client: httpx.AsyncClient | None,
) -> AbstractAsyncContextManager[httpx.AsyncClient]:
    """받은 클라이언트를 그대로 쓰거나, 없으면 새로 만들어 끝나면 닫는다."""
    if client is not None:
        return nullcontext(client)
    return httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS)


async def process_deletion(
    key: str,
    client: httpx.AsyncClient | None = None,
    now: datetime | None = None,
    delay: float = 0.0,
) -> None:
    """저장된 탈퇴 정보 한 건을 처리한다. 예외를 밖으로 내보내지 않는다.

    Args:
        key: 저장소 키 `{realm}:{user_id}`.
        client: 외부 호출에 쓸 HTTP 클라이언트. 없으면 새로 만든다.
        now: 판정 기준 시각. 없으면 현재 시각.
        delay: 처리 전 기다릴 초(수신 직후 Keycloak 삭제 커밋을 기다린다).
    """
    if key in _in_progress:
        logger.info("account_deletion: already in progress (key=%s)", key)
        _rerun.add(key)
        return
    _in_progress.add(key)
    try:
        if delay:
            await asyncio.sleep(delay)
        async with _http_client(client) as http:
            while True:
                _rerun.discard(key)
                await _process(key, http, now or datetime.now(timezone.utc))
                if key not in _rerun:
                    break
    except Exception:
        logger.exception("account_deletion: followup crashed (key=%s)", key)
    finally:
        _in_progress.discard(key)


async def _process(key: str, client: httpx.AsyncClient, now: datetime) -> None:
    """레코드를 읽어 provider별로 처리하고 결과를 저장한다."""
    with open_store() as cache:
        record = cache.get(key)
    if record is None or record.get("status") == STATUS_FAILED:
        return

    previous = record.get("providers", {})
    try:
        # 확장은 202를 받은 뒤에도 롤백될 수 있어, 실제로 지워진 사용자만 처리한다
        deleted = await user_deleted(client, record["realm"], record["user_id"])
    except ProcessingError as e:
        _finish(key, record, previous, e.code, now)
        return
    if not deleted:
        if _retry_window_over(key, record, now):
            _replace_if_unchanged(key, record, None)
            logger.warning(
                "account_deletion: deletion rolled back, record dropped "
                "(key=%s, event_id=%s)",
                key,
                record.get("event_id"),
            )
            return
        _finish(key, record, previous, "user_still_exists", now)
        return
    if Config.HANDOL_BFF_INTERNAL_URL:
        # 암호문이 필요 없으므로 복호화 실패와 상관없이 먼저 처리한다
        previous = await _run_bff(key, client, record, previous)
    try:
        payload = decrypt_payload(load_key(), record["envelope"])
    except HTTPException as e:
        # 키 교체·누락 등 운영에서 고치면 풀리는 문제라 일시 오류로 본다
        _finish(key, record, previous, str(e.detail), now)
        return
    results = await _run_handlers(key, client, payload, previous)
    _finish(key, record, results, None, now)


async def _run_bff(
    key: str,
    client: httpx.AsyncClient,
    record: dict[str, Any],
    previous: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """handol-bff 푸시 기기 삭제가 아직 안 끝났으면 시도하고 결과를 더해 돌려준다."""
    last = previous.get(BFF_RESULT_KEY, {})
    if last.get("result") in (RESULT_SUCCESS, RESULT_FAILED):
        return previous
    result, code = await _call_handler(
        key, BFF_RESULT_KEY, delete_bff_devices, client, {"user_id": record["user_id"]}
    )
    logger.info(
        "account_deletion: provider processed "
        "(event_id=%s, provider=%s, result=%s, code=%s)",
        record.get("event_id"),
        BFF_RESULT_KEY,
        result,
        code,
    )
    return {
        **previous,
        BFF_RESULT_KEY: {
            "result": result,
            "attempts": last.get("attempts", 0) + 1,
            "last_error": None if result == RESULT_SUCCESS else code,
        },
    }


async def _run_handlers(
    key: str,
    client: httpx.AsyncClient,
    payload: dict[str, Any],
    previous: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """끝나지 않은 provider만 다시 시도하고 provider별 결과를 돌려준다."""
    results = dict(previous)
    for identity in payload.get("identities") or []:
        if not isinstance(identity, dict):
            continue
        provider = str(identity.get("provider", "")).lower()
        handler = HANDLERS.get(provider)
        if handler is None:
            logger.warning(
                "account_deletion: unsupported provider skipped (key=%s, provider=%s)",
                key,
                provider,
            )
            continue
        last = results.get(provider, {})
        if last.get("result") in (RESULT_SUCCESS, RESULT_FAILED):
            continue
        result, code = await _call_handler(key, provider, handler, client, identity)
        results[provider] = {
            "result": result,
            "attempts": last.get("attempts", 0) + 1,
            "last_error": None if result == RESULT_SUCCESS else code,
        }
        logger.info(
            "account_deletion: provider processed "
            "(event_id=%s, provider=%s, result=%s, code=%s)",
            payload["event_id"],
            provider,
            result,
            code,
        )
    return results


async def _call_handler(
    key: str,
    provider: str,
    handler: Handler,
    client: httpx.AsyncClient,
    identity: dict[str, Any],
) -> Outcome:
    """핸들러를 부르고, 예상 못 한 예외는 일시 오류로 바꾼다."""
    try:
        result, code = await handler(client, identity)
    except Exception as e:
        # 예외 메시지·traceback에 토큰이 섞일 수 있어 예외 종류만 남긴다
        logger.error(
            "account_deletion: provider handler crashed (key=%s, provider=%s, error=%s)",
            key,
            provider,
            type(e).__name__,
        )
        return RESULT_RETRY, "unexpected_error"
    if code in ALREADY_DONE_CODES:
        logger.warning(
            "account_deletion: treated as already done (key=%s, provider=%s, code=%s)",
            key,
            provider,
            code,
        )
    return result, code


def _retry_window_over(key: str, record: dict[str, Any], now: datetime) -> bool:
    """받은 지 7일이 지났는지 본다. received_at을 읽을 수 없으면 지난 것으로 본다."""
    try:
        received_at = datetime.fromisoformat(record["received_at"])
        return now - received_at >= RETRY_WINDOW
    except (KeyError, TypeError, ValueError):
        logger.error(
            "account_deletion: invalid received_at, no more retries (key=%s)", key
        )
        return True


def _replace_if_unchanged(
    key: str, record: dict[str, Any], updated: dict[str, Any] | None
) -> None:
    """처리 중에 새 탈퇴 정보로 바뀌지 않았을 때만 기록을 바꾸거나 지운다."""
    with open_store() as cache, cache.transact():
        current = cache.get(key)
        if current is None or current.get("event_id") != record.get("event_id"):
            return
        if updated is None:
            cache.delete(key)
        else:
            cache.set(key, updated)


def _finish(
    key: str,
    record: dict[str, Any],
    results: dict[str, dict[str, Any]],
    record_error: str | None,
    now: datetime,
) -> None:
    """처리 결과로 레코드 상태를 정하고 저장하거나 지운다."""
    event_id = record.get("event_id")
    waiting = record_error is not None or any(
        r["result"] == RESULT_RETRY for r in results.values()
    )
    if not waiting and all(r["result"] == RESULT_SUCCESS for r in results.values()):
        # 모든 provider가 끝났거나 처리할 연동이 없으면 탈퇴 정보를 지운다
        _replace_if_unchanged(key, record, None)
        logger.info(
            "account_deletion: completed and deleted (key=%s, event_id=%s)",
            key,
            event_id,
        )
        return

    if waiting and _retry_window_over(key, record, now):
        # 받은 지 7일이 지나도 일시 오류면 최종 실패로 확정한다
        results = {
            provider: {**r, "result": RESULT_FAILED}
            if r["result"] == RESULT_RETRY
            else r
            for provider, r in results.items()
        }
        waiting = False

    status = STATUS_PENDING if waiting else STATUS_FAILED
    updated = {
        **record,
        "providers": results,
        "last_error": record_error,
        "status": status,
    }
    _replace_if_unchanged(key, record, updated)

    errors = {provider: r["last_error"] for provider, r in results.items()}
    if status == STATUS_FAILED:
        # TODO: 실패 알림 메일 (사용자에게 실패 사실과 직접 연결 해제 방법 안내)
        # TODO: 최종 실패 레코드 보존 기한(암호문에 이메일·Apple 토큰 포함)
        logger.error(
            "account_deletion: final failure (key=%s, event_id=%s, errors=%s, "
            "last_error=%s)",
            key,
            event_id,
            errors,
            record_error,
        )
    else:
        logger.info(
            "account_deletion: will retry (key=%s, event_id=%s, errors=%s, "
            "last_error=%s)",
            key,
            event_id,
            errors,
            record_error,
        )


async def retry_pending(
    client: httpx.AsyncClient | None = None, now: datetime | None = None
) -> None:
    """최종 실패가 아닌 모든 탈퇴 정보를 다시 처리한다."""
    with open_store() as cache:
        keys = [
            key
            for key in list(cache.iterkeys())
            if (cache.get(key) or {}).get("status") != STATUS_FAILED
        ]
    async with _http_client(client) as http:
        for key in keys:
            await process_deletion(key, http, now)
    logger.info("account_deletion: daily retry done (count=%s)", len(keys))


def seconds_until_next_run(now: datetime) -> float:
    """다음 재시도 시각(매일 01:00 KST)까지 남은 초를 돌려준다."""
    local = now.astimezone(KST)
    target = local.replace(hour=RETRY_HOUR_KST, minute=0, second=0, microsecond=0)
    if target <= local:
        target += timedelta(days=1)
    return (target - local).total_seconds()


async def run_daily_retry(job: Callable[[], Awaitable[None]] | None = None) -> None:
    """앱이 떠 있는 동안 매일 01:00 KST에 미완료 건을 재시도한다.

    Args:
        job: 재시도 작업. 없으면 탈퇴 후속 처리(retry_pending)를 돌린다.
    """
    while True:
        await asyncio.sleep(seconds_until_next_run(datetime.now(timezone.utc)))
        try:
            await (job or retry_pending)()
        except Exception:
            logger.exception("account_deletion: daily retry crashed")
