# 작업 지침

이 레포는 auth-relay의 코드와 개발 문서를 담습니다.

## 먼저 읽을 문서

| 작업 | 문서 |
| --- | --- |
| API 연동, 명세 변경 | `docs/api.md`, `docs/openapi.json` |
| 폴더 구성, 내부 동작 | `docs/architecture.md` |
| 코드 작성 | `docs/conventions.md` |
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

## 이 파일을 고칠 때

`CLAUDE.md`에도 똑같이 적용합니다.

- AI는 이 파일을 임의로 고치지 않습니다. 사용자의 지시에 맞춰 규칙을 더하거나 다듬는 개선도 임의로 하지 않습니다.
- AI는 수정이 꼭 필요하거나 이 파일에 오류가 있을 때만 사람에게 묻습니다. 묻기 전에 그 내용이 `AGENTS.md`에 필요한지, 오류가 없는지, 다른 규칙과 모순되지 않는지 판단합니다.
- 물을 때는 무엇이 왜 문제인지와 어떻게 고칠지를 함께 제안하고, 답을 받은 뒤에 고칩니다.
- 사용자는 답하기 전에 반드시 그 규칙이 `AGENTS.md`에 필요한지, 오류가 없는지, 다른 규칙과 모순되지 않는지 직접 판단합니다.
