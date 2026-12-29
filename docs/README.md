# auth-relay 문서 목차

> 제안 단계의 틀입니다. 정해지면 README의 내용을 아래 문서로 옮깁니다.

| 문서 | 읽는 사람 | 옮겨 올 README 항목 |
| --- | --- | --- |
| `README.md` | 처음 실행하는 사람 | 소개, 필수 준비 사항, 환경 변수, 클라이언트 설정, 시크릿 주입 규칙, 실행, 개발 가이드, 트러블슈팅 (그대로 둠) |
| `docs/api.md` | API를 호출하는 개발자 | 주요 API, 챗봇 서버 토큰 관리 가이드 |
| `docs/architecture.md` | 내부 코드를 고치는 개발자 | 아키텍처 개요, 인증 플로우, 프로젝트 구조, 토큰 서명 및 검증, 탈퇴 정보 저장소, 탈퇴 후속 처리, 앱 밖 연동 해제 처리, 세션 스토리지 |

## docs/api.md의 제목

1. 공통 규칙: 주소, 요청 서명, 오류 형식
2. 로그인 링크 발급: `POST /issue_login_link`
3. 로그인과 콜백: `GET /login/{lit}`, `GET /oidc/callback`
4. 챗봇 서버가 받는 토큰과 갱신 방법
5. 탈퇴 접수: `POST /internal/account-deletions`
6. 카카오와 Apple 웹훅: `/webhooks/...`

요청과 응답의 필드 목록은 FastAPI가 코드에서 자동으로 만듭니다. `docs/api.md`에는 언제 쓰는지와 주의할 점만 씁니다.

## docs/architecture.md의 제목

1. 라우터와 모듈 구성
2. 로그인 처리: 로그인 링크 토큰, PKCE, 세션 저장
3. 탈퇴 처리: 기록 저장, 연동 해제, 재시도
4. 앱 밖 연동 해제 처리와 운영 체크리스트

전체 로그인과 탈퇴 흐름은 [sandol-auth 인증 문서](https://github.com/teamSANDOL/sandol-auth/blob/main/docs/auth/README.md)에만 쓰고, 여기에는 auth-relay 안에서 일어나는 일만 씁니다.
