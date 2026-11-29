import logging
import logging.config

from uvicorn.config import LOGGING_CONFIG

from main import app


def access_line(path: str) -> str:
    record = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("203.0.113.1:5000", "GET", path, "1.1", 200),
        None,
    )
    assert logging.getLogger("uvicorn.access").filter(record)
    return record.getMessage()


def test_webhook_query_is_dropped_from_access_log() -> None:
    # 앱을 불러올 때 접속 로그 필터가 붙는지 본다
    assert app is not None
    line = access_line(
        "/relay/webhooks/kakao/unlink?app_id=1&user_id=1234567890&unlink_token=dummy"
    )

    assert "1234567890" not in line
    assert "dummy" not in line
    assert '"GET /relay/webhooks/kakao/unlink HTTP/1.1" 200' in line


def test_other_paths_keep_query() -> None:
    assert "/relay/login/abc?x=1" in access_line("/relay/login/abc?x=1")


def test_filter_survives_uvicorn_logging_setup() -> None:
    logging.config.dictConfig(LOGGING_CONFIG)

    line = access_line("/webhooks/kakao/unlink?user_id=1234567890")

    assert "1234567890" not in line
