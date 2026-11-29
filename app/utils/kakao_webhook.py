from __future__ import annotations

from hmac import compare_digest
from urllib.parse import parse_qs

from fastapi import Request

from app.config import Config, logger

MASK_MIN_LENGTH = 8


def mask_token(value: str | None) -> str:
    if not value:
        return "none"
    if len(value) <= MASK_MIN_LENGTH:
        return "****"
    return f"{value[:4]}...{value[-4:]}"


def mask_user_id(user_id: str | None) -> str:
    if not user_id:
        return "none"
    if len(user_id) <= MASK_MIN_LENGTH:
        return "****"
    return f"{user_id[:2]}***{user_id[-2:]}"


def extract_admin_key(authorization: str | None) -> str | None:
    if not authorization:
        return None

    prefix = "KakaoAK "
    if not authorization.startswith(prefix):
        return None

    admin_key = authorization[len(prefix) :].strip()
    return admin_key or None


def is_valid_primary_admin_key(admin_key: str | None) -> bool:
    primary_admin_key = Config.KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY
    if not primary_admin_key:
        logger.error(
            "kakao_unlink_webhook: missing KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY configuration"
        )
        return False

    if admin_key is None:
        return False
    # 키 비교 시간으로 값을 추측하지 못하게 상수 시간 비교를 쓴다
    received = admin_key.encode()
    if not compare_digest(received, primary_admin_key.encode()):
        return False

    allowed_admin_keys = Config.KAKAO_WEBHOOK_ALLOWED_ADMIN_KEYS
    if allowed_admin_keys and not any(
        compare_digest(received, key.encode()) for key in allowed_admin_keys
    ):
        return False

    return True


async def parse_webhook_payload(request: Request) -> dict[str, str]:
    payload = dict(request.query_params)
    if request.method == "GET":
        return payload

    content_type = request.headers.get("Content-Type", "")
    if "application/x-www-form-urlencoded" in content_type:
        form_body = (await request.body()).decode("utf-8")
        parsed_form = parse_qs(form_body, keep_blank_values=True)
        payload.update({key: values[-1] for key, values in parsed_form.items()})

    return payload
