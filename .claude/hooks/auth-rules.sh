#!/bin/sh
# 인증 정본의 '꼭 지킬 규칙' 절만 세션에 보여 준다. 실패해도 세션을 막지 않는다.
url=https://raw.githubusercontent.com/teamSANDOL/sandol-auth/main/docs/auth/flows.md
rules=$(curl -fsSL --max-time 5 "$url" 2>/dev/null | awk '/^## /{p=($0=="## 꼭 지킬 규칙")} p')
if [ -n "$rules" ]; then
  printf '인증 정본(%s)의 일부입니다. 흐름 전체가 필요하면 이 주소를 읽으세요.\n\n%s\n' "$url" "$rules"
else
  printf '인증 정본을 읽지 못함: %s (접속 실패 또는 "꼭 지킬 규칙" 절 없음). 토큰, issuer, 로그인·탈퇴, 서비스 사이 요청을 바꾸기 전에 직접 읽고, 안 되면 추측하지 말고 사람에게 알리세요.\n' "$url"
fi
