"""Config: FastAPI 앱의 설정을 정의하는 모듈입니다."""

from __future__ import annotations
import os
import logging
from typing import List

# 현재 파일이 위치한 디렉터리 (config 폴더의 절대 경로)
CONFIG_DIR = os.path.dirname(__file__)
CONFIG_DIR = os.path.abspath(CONFIG_DIR)

SERVICE_DIR = os.path.abspath(os.path.join(CONFIG_DIR, "../.."))
# 로깅 설정
logger = logging.getLogger("sandol-auth-relay-service")
logger.setLevel(logging.DEBUG)  # 모든 로그 기록

console_handler = logging.StreamHandler()
if os.getenv("DEBUG", "False").lower() == "true":
    console_handler.setLevel(logging.DEBUG)  # DEBUG 이상 출력
else:
    # DEBUG 모드가 아닐 때는 INFO 이상만 출력
    console_handler.setLevel(logging.INFO)  # INFO 이상만 출력
console_formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
console_handler.setFormatter(console_formatter)

if not logger.handlers:
    logger.addHandler(console_handler)


# uvicorn 접속 로그 인자 (client, method, path, http_version, status) 중 path 위치
ACCESS_LOG_PATH_INDEX = 2


class WebhookQueryFilter(logging.Filter):
    """uvicorn 접속 로그에서 웹훅 경로의 쿼리스트링을 지운다.

    카카오 연결 해제 웹훅은 GET이면 user_id 등을 쿼리로 보낸다. 접속 로그 인자는
    (client, method, path, http_version, status)이고 path에 root_path(/relay)가 붙을
    수 있어 "/webhooks/" 포함 여부로 판단한다.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        """웹훅 경로면 path 인자에서 "?" 뒤를 잘라 낸다."""
        args = record.args
        i = ACCESS_LOG_PATH_INDEX
        if isinstance(args, tuple) and len(args) > i:
            path = args[i]
            if isinstance(path, str) and "/webhooks/" in path:
                record.args = (*args[:i], path.split("?", 1)[0], *args[i + 1 :])
        return True


# uvicorn은 로깅 설정 뒤 앱을 불러오고 dictConfig는 기존 필터를 지우지 않으므로
# 실행 방식(CLI, Dockerfile CMD, uvicorn.run)과 관계없이 적용된다
logging.getLogger("uvicorn.access").addFilter(WebhookQueryFilter())


def parse_issue_link_auth_mode(raw: str | None) -> str:
    """ISSUE_LINK_AUTH_MODE 값을 정규화한다(trim·소문자, 빈 값은 warn).

    잘못된 값은 그대로 돌려주고 main lifespan에서 기동을 실패시킨다.
    """
    return (raw or "").strip().lower() or "warn"


class Config:
    """Config: 애플리케이션 전역 설정을 제공한다.

    Attributes:
        BASE_URL (str): 외부에서 접근 가능한 relay의 기준 URL.
        JWT_SECRET (str): LIT 서명/검증에 사용하는 HS256 시크릿.
        LIT_ISSUER (str): LIT 토큰의 발급자 식별자.
        LIT_AUDIENCE (str): LIT 토큰의 대상자 식별자.
        STATE_TTL_SECONDS (int): state/nonce/code_verifier의 만료 시간(초).
        RELAY_TO_CHATBOT_HMAC_SECRET (str): relay→chatbot HMAC 서명 공유 시크릿.
        REDIRECT_ALLOWLIST (List[str]): 최종 리다이렉트 허용 도메인 또는 경로 prefix 목록.
    """

    CLIENTS_FILE = os.path.join(CONFIG_DIR, "clients.json")
    BASE_URL: str = os.getenv("BASE_URL", "https://relay.example.com")
    JWT_SECRET: str = os.getenv("JWT_SECRET", "dev-secret-please-change")
    LIT_ISSUER: str = os.getenv("LIT_ISSUER", "auth-relay")
    LIT_AUDIENCE: str = os.getenv("LIT_AUDIENCE", "lit-consumer")
    STATE_TTL_SECONDS: int = int(os.getenv("STATE_TTL_SECONDS", "600"))

    CHATBOT_CALLBACK_TIMEOUT_SECONDS: float = float(
        os.getenv("CHATBOT_CALLBACK_TIMEOUT_SECONDS", "8.0")
    )

    RELAY_TO_CHATBOT_HMAC_SECRET: str = os.getenv(
        "RELAY_TO_CHATBOT_HMAC_SECRET", "dev-hmac-secret-please-change"
    )

    # issue_login_link 호출자 서명 검증 모드: off | warn | enforce
    ISSUE_LINK_AUTH_MODE: str = parse_issue_link_auth_mode(
        os.getenv("ISSUE_LINK_AUTH_MODE")
    )
    ISSUE_LINK_AUTH_SKEW_SECONDS: int = int(
        os.getenv("ISSUE_LINK_AUTH_SKEW_SECONDS", "300")
    )

    KAKAO_BOT_APP_ID: str = os.getenv("KAKAO_BOT_APP_ID", "")
    # 카카오 앱 대표 어드민 키(웹훅 검증·연결 해제 공용). 운영 .env 호환을 위해 이름 유지
    KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY: str = os.getenv(
        "KAKAO_WEBHOOK_PRIMARY_ADMIN_KEY", ""
    )
    KAKAO_WEBHOOK_ALLOWED_ADMIN_KEYS: List[str] = [
        s.strip()
        for s in os.getenv("KAKAO_WEBHOOK_ALLOWED_ADMIN_KEYS", "").split(",")
        if s.strip()
    ]

    # 내부 허용 리다이렉트(prefix 매칭). 환경 변수로 설정, 기본값은 "/"만 허용.
    REDIRECT_ALLOWLIST: List[str] = [
        s.strip() for s in os.getenv("REDIRECT_ALLOWLIST", "/").split(",") if s.strip()
    ]
    # 회원 탈퇴 수신: Keycloak user-deletion 확장과 같은 키 ID, AES-256 키(Base64)
    SANDOL_DELETION_KEY_ID: str = (
        os.getenv("SANDOL_DELETION_KEY_ID", "").strip() or "v1"
    )
    SANDOL_DELETION_KEY: str = os.getenv("SANDOL_DELETION_KEY", "").strip()
    DELETION_STORE_DIR: str = os.getenv(
        "DELETION_STORE_DIR", ""
    ).strip() or os.path.join(SERVICE_DIR, ".cache", "deletions")
    # 회원 탈퇴 후속 처리: Apple 토큰 폐기용 Sign in with Apple 키(.p8 파일 경로)
    APPLE_TEAM_ID: str = os.getenv("APPLE_TEAM_ID", "").strip()
    APPLE_KEY_ID: str = os.getenv("APPLE_KEY_ID", "").strip()
    APPLE_PRIVATE_KEY_PATH: str = os.getenv("APPLE_PRIVATE_KEY_PATH", "").strip()

    # 회원 탈퇴 후속 처리: handol-bff(한돌이 앱 서버)의 푸시 기기 등록 삭제
    # BFF 내부 기준 주소(root_path 포함, 예: http://handol-bff:80/bff). 비우면 이 단계를 건너뛴다
    HANDOL_BFF_INTERNAL_URL: str = (
        os.getenv("HANDOL_BFF_INTERNAL_URL", "").strip().rstrip("/")
    )
    # handol-bff의 RELAY_CLIENT_SECRETS와 같은 값
    HANDOL_BFF_HMAC_SECRET: str = os.getenv("HANDOL_BFF_HMAC_SECRET", "").strip()

    # 앱 밖(카카오·Apple) 연동 해제: 웹훅 서명 검증 대상(aud)
    # 카카오 계정 상태 변경 웹훅 SET의 aud(대표 REST API 키)
    KAKAO_REST_API_KEY: str = os.getenv("KAKAO_REST_API_KEY", "").strip()
    # Apple 서버 알림 JWT의 aud로 허용할 App ID·Services ID(콤마 구분)
    APPLE_CLIENT_IDS: List[str] = [
        s.strip() for s in os.getenv("APPLE_CLIENT_IDS", "").split(",") if s.strip()
    ]
    # 앱 밖 연동 해제: Keycloak Admin API(서비스 계정, client credentials)
    KC_ADMIN_URL: str = os.getenv("KC_ADMIN_URL", "http://keycloak:8080/auth").rstrip(
        "/"
    )
    KC_ADMIN_REALM: str = os.getenv("KC_ADMIN_REALM", "Sandori").strip()
    KC_ADMIN_CLIENT_ID: str = os.getenv("KC_ADMIN_CLIENT_ID", "").strip()
    KC_ADMIN_CLIENT_SECRET: str = os.getenv("KC_ADMIN_CLIENT_SECRET", "").strip()
    KC_KAKAO_IDP_ALIAS: str = os.getenv("KC_KAKAO_IDP_ALIAS", "Kakao").strip()
    KC_APPLE_IDP_ALIAS: str = os.getenv("KC_APPLE_IDP_ALIAS", "apple").strip()

    class HttpStatus:
        """Enum: HTTP 상태 코드를 정의한다.

        Attributes:
            OK (int): 200 OK.
            CREATED (int): 201 Created.
            NO_CONTENT (int): 204 No Content.
            MULTIPLE_CHOICES (int): 300 Multiple Choices.
            MOVED_PERMANENTLY (int): 301 Moved Permanently.
            FOUND (int): 302 Found.
            BAD_REQUEST (int): 400 Bad Request.
            UNAUTHORIZED (int): 401 Unauthorized.
            FORBIDDEN (int): 403 Forbidden.
            NOT_FOUND (int): 404 Not Found.
            NOT_ACCEPTABLE (int): 406 Not Acceptable.
            CONFLICT (int): 409 Conflict.
            UNSUPPORTED_MEDIA_TYPE (int): 415 Unsupported Media Type.
            INTERNAL_SERVER_ERROR (int): 500 Internal Server Error.
            NOT_IMPLEMENTED (int): 501 Not Implemented.
            BAD_GATEWAY (int): 502 Bad Gateway.
        """

        OK = 200
        CREATED = 201
        NO_CONTENT = 204
        MULTIPLE_CHOICES = 300
        MOVED_PERMANENTLY = 301
        FOUND = 302
        BAD_REQUEST = 400
        UNAUTHORIZED = 401
        FORBIDDEN = 403
        NOT_FOUND = 404
        NOT_ACCEPTABLE = 406
        CONFLICT = 409
        UNSUPPORTED_MEDIA_TYPE = 415
        INTERNAL_SERVER_ERROR = 500
        NOT_IMPLEMENTED = 501
        BAD_GATEWAY = 502
