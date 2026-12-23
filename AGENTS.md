# 작업 지침

이 레포는 auth-relay의 코드와 개발 문서를 담습니다.

## 먼저 읽을 문서

| 작업 | 문서 |
| --- | --- |
| API 연동, 명세 변경 | `docs/api.md`, `docs/openapi.json` |
| 내부 동작 | `docs/architecture.md` |
| 설정, 운영 | `docs/operations.md` |
| 여러 서비스에 걸친 인증 흐름 | 아래 인증 정본 |

인증 정본은 `sandol-auth` 레포에 있습니다. 복제(clone)하지 말고 다음 명령으로 읽습니다. 실패하면 추측하지 말고 멈춘 뒤 실패를 알립니다.

```bash
curl -fsSL https://raw.githubusercontent.com/teamSANDOL/sandol-auth/main/docs/auth/flows.md
```

## 규칙

- 기능이 바뀌면 같은 변경에서 문서도 고칩니다.
- API가 바뀌면 `docs/api.md`의 명령으로 `docs/openapi.json`을 다시 뽑습니다. 손으로 고치지 않습니다.
- 여러 서비스에 걸친 흐름은 `sandol-auth`에 쓰고, 여기서는 링크합니다.
- 커밋 전에 `uv run pytest -q`를 실행합니다.
- 공개 레포입니다. 서버 주소, 비밀값, 개인 정보를 커밋하지 않습니다.
- 이 파일과 `CLAUDE.md`는 AI가 고치지 않습니다. 바꿀 것이 있으면 사람에게 제안합니다.
