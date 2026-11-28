"""Keycloak Admin API 호출 도구(서비스 계정, client credentials)입니다.

앱 밖 연동 해제 처리와 탈퇴 후속 처리가 함께 쓴다. 오류 코드에는 값·토큰을 넣지 않는다.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from app.config import Config


class ProcessingError(Exception):
    """처리 실패. code는 저장·로그용 오류 코드(값·토큰 없음), final이면 재시도 안 함."""

    def __init__(self, code: str, final: bool = False) -> None:
        """오류 코드와 최종 실패 여부를 담는다."""
        super().__init__(code)
        self.code = code
        self.final = final


async def send(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    ok: tuple[int, ...] = (200, 204),
    **kwargs: Any,
) -> httpx.Response:
    """요청을 보내고 ok가 아닌 상태 코드는 ProcessingError로 바꾼다."""
    try:
        response = await client.request(method, url, **kwargs)
    except httpx.HTTPError as e:
        raise ProcessingError("kc_network_error") from e
    if response.status_code not in ok:
        raise ProcessingError(f"kc_http_{response.status_code}")
    return response


def json_body(response: httpx.Response, kind: type) -> Any:
    """응답 JSON을 꺼내고 형식(list/dict)을 확인한다."""
    try:
        body = response.json()
    except ValueError as e:
        raise ProcessingError("kc_bad_response") from e
    if not isinstance(body, kind):
        raise ProcessingError("kc_bad_response")
    return body


class KeycloakAdmin:
    """서비스 계정 토큰으로 realm Admin API를 부른다."""

    def __init__(self, client: httpx.AsyncClient, token: str) -> None:
        """HTTP 클라이언트와 액세스 토큰을 받는다."""
        self.client = client
        self.headers = {"Authorization": f"Bearer {token}"}
        realm = quote(Config.KC_ADMIN_REALM, safe="")
        self.base = f"{Config.KC_ADMIN_URL}/admin/realms/{realm}"

    @classmethod
    async def login(cls, client: httpx.AsyncClient) -> KeycloakAdmin:
        """client credentials로 토큰을 받는다."""
        if not (Config.KC_ADMIN_CLIENT_ID and Config.KC_ADMIN_CLIENT_SECRET):
            raise ProcessingError("kc_not_configured")
        realm = quote(Config.KC_ADMIN_REALM, safe="")
        response = await send(
            client,
            "POST",
            f"{Config.KC_ADMIN_URL}/realms/{realm}/protocol/openid-connect/token",
            ok=(200,),
            data={
                "grant_type": "client_credentials",
                "client_id": Config.KC_ADMIN_CLIENT_ID,
                "client_secret": Config.KC_ADMIN_CLIENT_SECRET,
            },
        )
        token = json_body(response, dict).get("access_token")
        if not isinstance(token, str):
            raise ProcessingError("kc_bad_response")
        return cls(client, token)

    async def call(
        self, method: str, path: str, ok: tuple[int, ...] = (200, 204), **kwargs: Any
    ) -> httpx.Response:
        """realm Admin API 경로를 부른다."""
        return await send(
            self.client, method, self.base + path, ok, headers=self.headers, **kwargs
        )

    async def find_user(self, alias: str, idp_user_id: str) -> dict[str, Any] | None:
        """IdP 연동으로 사용자를 찾는다. 여러 명이면 고르지 않고 오류로 본다."""
        response = await self.call(
            "GET", "/users", params={"idpAlias": alias, "idpUserId": idp_user_id}
        )
        users = json_body(response, list)
        if len(users) > 1:
            raise ProcessingError("multiple_users")
        return users[0] if users else None


async def user_deleted(client: httpx.AsyncClient, realm: str, user_id: str) -> bool:
    """Keycloak에 사용자가 없으면(404) True, 있으면 False. 조회 실패는 ProcessingError."""
    if realm != Config.KC_ADMIN_REALM:
        raise ProcessingError("realm_not_managed")
    admin = await KeycloakAdmin.login(client)
    path = f"/users/{quote(user_id, safe='')}"
    response = await admin.call("GET", path, ok=(200, 404))
    return response.status_code == httpx.codes.NOT_FOUND
