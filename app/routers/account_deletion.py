"""회원 탈퇴 정보 수신 라우터입니다."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from app.config import logger
from app.utils.account_deletion import (
    check_occurred_at,
    decrypt_payload,
    load_key,
    parse_envelope,
    save_deletion,
    store_key,
)
from app.utils.account_deletion_followup import process_deletion

router = APIRouter(tags=["internal"])

# Keycloak은 202를 받은 뒤 삭제 트랜잭션을 커밋한다. 1차 시도는 잠시 기다린 뒤 시작한다
COMMIT_WAIT_SECONDS = 3.0


@router.post("/internal/account-deletions")
async def receive_account_deletion(
    request: Request, background_tasks: BackgroundTasks
) -> JSONResponse:
    """Keycloak이 보낸 탈퇴 정보를 검증해 저장하고 202로 응답한다.

    후속 처리(1차 시도)는 응답을 보낸 뒤 백그라운드에서 한다. Keycloak은 5초 안에
    202를 받아야 삭제를 진행하므로 응답을 늦추지 않는다.
    """
    # 게이트웨이는 항상 이 헤더를 붙이므로, 있으면 외부 요청으로 보고 없는 주소처럼 응답한다
    if "x-forwarded-for" in request.headers or "x-real-ip" in request.headers:
        logger.warning("account_deletion: blocked request through gateway")
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")

    key = load_key()
    envelope = parse_envelope(await request.body())
    payload = decrypt_payload(key, envelope)
    check_occurred_at(payload, datetime.now(timezone.utc))
    event_id = payload["event_id"]

    try:
        # diskcache(동기, synchronous=FULL)가 이벤트 루프를 막지 않게 스레드에서 저장한다
        created = await run_in_threadpool(save_deletion, envelope, payload)
    except Exception as e:
        logger.exception("account_deletion: store failed (event_id=%s)", event_id)
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR, "storage_failed"
        ) from e

    logger.info(
        "account_deletion: accepted (event_id=%s, realm=%s, user_id=%s, created=%s)",
        event_id,
        payload["realm"],
        payload["user_id"],
        created,
    )
    background_tasks.add_task(
        process_deletion,
        store_key(payload["realm"], payload["user_id"]),
        delay=COMMIT_WAIT_SECONDS,
    )
    return JSONResponse({"event_id": event_id}, status_code=status.HTTP_202_ACCEPTED)
