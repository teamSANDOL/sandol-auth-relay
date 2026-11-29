from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Request, Response
from fastapi.responses import JSONResponse

from app.config import Config, logger
from app.utils.idp_events import (
    ACTION_UNLINK,
    EventRejectedError,
    EventUnavailableError,
    apple_records,
    kakao_records,
    new_record,
    process_event,
    save_event,
)
from app.utils.kakao_webhook import (
    extract_admin_key,
    is_valid_primary_admin_key,
    mask_token,
    mask_user_id,
    parse_webhook_payload,
)

router = APIRouter(tags=["webhook"])

# 서명 토큰 한 개면 충분하다. 더 큰 본문은 끝까지 읽지 않고 거절한다
MAX_EVENT_BODY_BYTES = 64 * 1024


async def _read_limited(request: Request) -> bytes | None:
    """본문을 읽는다. MAX_EVENT_BODY_BYTES를 넘으면 읽기를 멈추고 None을 돌려준다."""
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_EVENT_BODY_BYTES:
            return None
    return bytes(body)


@router.api_route("/webhooks/kakao/unlink", methods=["GET", "POST"])
async def kakao_unlink_webhook(request: Request, background_tasks: BackgroundTasks):
    try:
        authorization = request.headers.get("Authorization")
        admin_key = extract_admin_key(authorization)

        if not is_valid_primary_admin_key(admin_key):
            logger.warning(
                "kakao_unlink_webhook: invalid admin key (token=%s)",
                mask_token(admin_key),
            )
            return Response(status_code=Config.HttpStatus.OK)

        payload = await parse_webhook_payload(request)

        app_id = payload.get("app_id")
        user_id = payload.get("user_id")
        referrer_type = payload.get("referrer_type")
        masked_user_id = mask_user_id(user_id)

        if not app_id or not user_id or not referrer_type:
            logger.warning(
                "kakao_unlink_webhook: missing required payload fields (payload_keys=%s)",
                sorted(payload.keys()),
            )
            return Response(status_code=Config.HttpStatus.OK)

        if Config.KAKAO_BOT_APP_ID and app_id != Config.KAKAO_BOT_APP_ID:
            logger.warning(
                "kakao_unlink_webhook: app_id mismatch (received=%s, expected=%s)",
                app_id,
                Config.KAKAO_BOT_APP_ID,
            )
            return Response(status_code=Config.HttpStatus.OK)

        # 이 웹훅에는 이벤트 시각이 없어 받은 시각을 이벤트 시각으로 쓴다
        now = datetime.now(timezone.utc)
        record = new_record(
            ACTION_UNLINK,
            Config.KC_KAKAO_IDP_ALIAS,
            user_id,
            int(now.timestamp()),
            now,
        )
        key = await asyncio.to_thread(save_event, record)
        logger.info(
            "kakao_unlink_webhook: event stored (app_id=%s, user_id=%s, referrer_type=%s)",
            app_id,
            masked_user_id,
            referrer_type,
        )
        background_tasks.add_task(process_event, key)
    except Exception as e:
        # 카카오는 오류에도 200을 요구하고 다시 보내지 않으므로 기록만 남긴다
        logger.error(
            "kakao_unlink_webhook: unexpected error while handling webhook (error=%s)",
            type(e).__name__,
        )

    return Response(status_code=Config.HttpStatus.OK)


async def _accept(
    source: str,
    token: str,
    parse: Callable[[str, datetime], list[dict[str, Any]]],
    background_tasks: BackgroundTasks,
) -> Response | None:
    """검증·저장하고 처리를 예약한다. 실패하면 보낼 응답을, 성공하면 None을 돌려준다.

    공개키 조회 실패·설정 누락·저장 실패는 503으로 응답해 다시 보내게 한다.
    """
    try:
        # 공개키 조회(urllib)가 이벤트 루프를 막지 않게 스레드에서 검증한다
        records = await asyncio.to_thread(parse, token, datetime.now(timezone.utc))
    except EventRejectedError as e:
        logger.warning("%s: rejected (err=%s)", source, e.err)
        return JSONResponse(
            {"err": e.err, "description": "event token verification failed"},
            status_code=Config.HttpStatus.BAD_REQUEST,
        )
    except EventUnavailableError as e:
        logger.error("%s: cannot verify now (reason=%s)", source, e)
        return Response(status_code=503)
    try:
        # diskcache(동기)가 이벤트 루프를 막지 않게 스레드에서 저장한다
        keys = [await asyncio.to_thread(save_event, record) for record in records]
    except Exception as e:
        logger.error("%s: store failed (error=%s)", source, type(e).__name__)
        return Response(status_code=503)
    for record, key in zip(records, keys, strict=True):
        logger.info(
            "%s: event stored (action=%s, user=%s:%s)",
            source,
            record["action"],
            record["alias"],
            mask_user_id(record["idp_user_id"]),
        )
        background_tasks.add_task(process_event, key)
    return None


@router.post("/webhooks/kakao/account-status")
async def kakao_account_status_webhook(
    request: Request, background_tasks: BackgroundTasks
) -> Response:
    """카카오 계정 상태 변경 웹훅(SET). 성공은 본문 없는 202, 검증 실패는 400(RFC 8935)."""
    body = await _read_limited(request)
    if body is None:
        logger.warning("kakao_account_status: rejected (err=body_too_large)")
        return JSONResponse(
            {"err": "invalid_request", "description": "body too large"},
            status_code=Config.HttpStatus.BAD_REQUEST,
        )
    token = body.decode("utf-8", errors="replace").strip()
    failed = await _accept(
        "kakao_account_status", token, kakao_records, background_tasks
    )
    return failed or Response(status_code=202)


@router.post("/webhooks/apple/notifications")
async def apple_notifications_webhook(
    request: Request, background_tasks: BackgroundTasks
) -> Response:
    """Sign in with Apple 서버 알림. 본문은 {"payload": "<JWT>"}이다."""
    raw = await _read_limited(request)
    try:
        body = json.loads(raw) if raw is not None else None
    except ValueError:
        body = None
    token = body.get("payload") if isinstance(body, dict) else None
    if not isinstance(token, str):
        logger.warning("apple_notifications: rejected (err=invalid_request)")
        return Response(status_code=Config.HttpStatus.BAD_REQUEST)
    failed = await _accept(
        "apple_notifications", token, apple_records, background_tasks
    )
    if failed is not None and failed.status_code == Config.HttpStatus.BAD_REQUEST:
        return Response(status_code=Config.HttpStatus.BAD_REQUEST)
    return failed or Response(status_code=Config.HttpStatus.OK)
