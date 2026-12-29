# 작업 지침

auth-relay는 챗봇 로그인을 중계하고, 탈퇴한 사용자의 Apple과 카카오 연동을 해제하는 FastAPI 서버입니다. 이 파일은 목차입니다.

## 작업별로 볼 곳

| 작업 | 문서 | 코드 |
| --- | --- | --- |
| 로그인 링크, 로그인 콜백 | README의 "주요 API" | `app/routers/auth.py`, `app/utils/request_signing.py` |
| 탈퇴 접수와 후속 처리 | README의 "탈퇴 후속 처리" | `app/routers/account_deletion.py`, `app/utils/account_deletion_followup.py` |
| 카카오, Apple 웹훅 | README의 "앱 밖 연동 해제 처리" | `app/routers/webhook.py`, `app/utils/idp_events.py` |
| 환경 변수 | README의 "환경 변수" | `app/config/config.py` |
| 전체 로그인과 탈퇴 흐름 | [sandol-auth 인증 문서](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/auth/README.md) | |

## 지킬 것

- 토큰, 비밀값, 개인정보를 로그에 남기거나 커밋하지 않습니다.
- 요청 서명이나 콜백 형식을 바꾸면 챗봇 서버도 함께 바꿔야 합니다.
- 동작을 바꾸면 같은 PR에서 관련 문서도 고칩니다.
- 같은 내용은 한 문서에만 쓰고, 다른 문서에서는 링크합니다.

코드를 고친 뒤에는 테스트를 실행합니다.

```bash
uv run pytest
```

AI는 이 파일을 직접 고치지 않고 사람에게 제안합니다.
