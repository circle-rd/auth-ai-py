from __future__ import annotations

import asyncio
import json
import time
from dataclasses import asdict
from unittest.mock import AsyncMock, patch

import httpx2
import pytest

from auth_ai import AuthAiError
from auth_ai.device import DEVICE_GRANT_TYPE
from tests.support.mock_idp import (
    CLIENT_ID,
    ISSUER,
    RecordedRequest,
    create_mock_idp,
    create_test_auth,
    json_response,
)

RESOURCE = "https://relay.test"


def tokens(refresh: str = "refresh-1") -> dict[str, object]:
    return {
        "access_token": "access-1",
        "token_type": "Bearer",
        "expires_in": 300,
        "refresh_token": refresh,
        "scope": "gpu:execute",
    }


@pytest.mark.asyncio
async def test_requests_a_code_and_polls_until_approval() -> None:
    idp = create_mock_idp()
    polls = {"count": 0}

    def token_handler(_request: RecordedRequest) -> httpx2.Response:
        polls["count"] += 1
        if polls["count"] == 1:
            return json_response({"error": "authorization_pending"}, 400)
        return json_response(tokens())

    idp.token_handler = token_handler
    auth = create_test_auth(idp, client_secret=None)

    authorization = await auth.request_device_code(["gpu:execute"], resource=RESOURCE)
    assert authorization.user_code == "ABCD-EFGH"
    assert authorization.verification_uri == f"{ISSUER}/device"
    now = int(time.time())
    assert now + 598 <= authorization.expires_at <= now + 602
    assert authorization.interval == 1

    with patch("auth_ai.device.asyncio.sleep", new=AsyncMock()) as sleep:
        result = await auth.poll_device_token(authorization)

    assert result.access_token == "access-1"
    assert result.refresh_token == "refresh-1"
    assert result.scope == "gpu:execute"
    assert sleep.await_count >= 1
    device_call = idp.requests_to("/device")[0]
    assert device_call.form["scope"] == "gpu:execute"
    assert device_call.form["resource"] == RESOURCE
    token_call = idp.requests_to("/token")[0]
    assert token_call.form["grant_type"] == DEVICE_GRANT_TYPE
    assert token_call.form["device_code"] == "device-secret-123"
    assert token_call.form["resource"] == RESOURCE


@pytest.mark.asyncio
async def test_keeps_the_device_code_out_of_repr_json_and_errors() -> None:
    idp = create_mock_idp()
    idp.token_handler = lambda _request: json_response({"error": "access_denied"}, 400)
    auth = create_test_auth(idp, client_secret=None)
    authorization = await auth.request_device_code(["gpu:execute"])

    for rendered in (repr(authorization), json.dumps(asdict(authorization)), str(authorization)):
        assert "device-secret-123" not in rendered

    with pytest.raises(AuthAiError) as raised:
        await auth.poll_device_token(authorization)
    assert "device-secret-123" not in str(raised.value)
    assert "device-secret-123" not in json.dumps(raised.value.to_json())


@pytest.mark.asyncio
async def test_requires_the_device_authorization_endpoint() -> None:
    idp = create_mock_idp()
    del idp.metadata["device_authorization_endpoint"]
    auth = create_test_auth(idp, client_secret=None)
    with pytest.raises(AuthAiError) as raised:
        await auth.request_device_code(["gpu:execute"])
    assert raised.value.code == "OIDC_004"


@pytest.mark.asyncio
@pytest.mark.parametrize("oauth_error", ["access_denied", "expired_token"])
async def test_maps_terminal_refusals_to_oidc_005(oauth_error: str) -> None:
    idp = create_mock_idp()
    idp.token_handler = lambda _request: json_response({"error": oauth_error}, 400)
    auth = create_test_auth(idp, client_secret=None)
    authorization = await auth.request_device_code(["gpu:execute"])
    with pytest.raises(AuthAiError) as raised:
        await auth.poll_device_token(authorization)
    assert raised.value.code == "OIDC_005"
    assert raised.value.details == {"oauthError": oauth_error, "status": 400}


@pytest.mark.asyncio
async def test_adds_five_seconds_after_slow_down() -> None:
    idp = create_mock_idp()
    polls = {"count": 0}

    def token_handler(_request: RecordedRequest) -> httpx2.Response:
        polls["count"] += 1
        if polls["count"] == 1:
            return json_response({"error": "slow_down"}, 400)
        return json_response(tokens("refresh-2"))

    idp.token_handler = token_handler
    auth = create_test_auth(idp, client_secret=None)
    authorization = await auth.request_device_code(["gpu:execute"])
    with patch("auth_ai.device.asyncio.sleep", new=AsyncMock()) as sleep:
        await auth.poll_device_token(authorization)
    assert [call.args[0] for call in sleep.await_args_list] == [1, 6]


@pytest.mark.asyncio
async def test_cancels_the_wait_through_the_event() -> None:
    idp = create_mock_idp()
    idp.token_handler = lambda _request: json_response({"error": "authorization_pending"}, 400)
    auth = create_test_auth(idp, client_secret=None)
    authorization = await auth.request_device_code(["gpu:execute"])
    cancel = asyncio.Event()
    loop = asyncio.get_running_loop()
    loop.call_later(0.01, cancel.set)
    with pytest.raises(AuthAiError) as raised:
        await auth.poll_device_token(authorization, cancel=cancel)
    assert raised.value.code == "OIDC_005"


@pytest.mark.asyncio
async def test_public_client_sends_no_secret() -> None:
    idp = create_mock_idp()
    idp.token_handler = lambda _request: json_response(tokens("refresh-3"))
    auth = create_test_auth(idp, client_secret=None)
    authorization = await auth.request_device_code(["gpu:execute"])
    with patch("auth_ai.device.asyncio.sleep", new=AsyncMock()):
        await auth.poll_device_token(authorization)
    for request in [*idp.requests_to("/device"), *idp.requests_to("/token")]:
        assert request.form["client_id"] == CLIENT_ID
        assert "client_secret" not in request.form
        assert "authorization" not in request.headers


@pytest.mark.asyncio
async def test_rejects_an_unknown_or_already_consumed_authorization() -> None:
    idp = create_mock_idp()
    idp.token_handler = lambda _request: json_response(tokens())
    auth = create_test_auth(idp, client_secret=None)
    authorization = await auth.request_device_code(["gpu:execute"])
    with patch("auth_ai.device.asyncio.sleep", new=AsyncMock()):
        await auth.poll_device_token(authorization)
    with pytest.raises(AuthAiError) as raised:
        await auth.poll_device_token(authorization)
    assert raised.value.code == "OIDC_005"


@pytest.mark.asyncio
async def test_rejects_malformed_device_and_token_answers() -> None:
    idp = create_mock_idp()
    idp.device_handler = lambda _request: json_response({"user_code": "x"})
    auth = create_test_auth(idp, client_secret=None)
    with pytest.raises(AuthAiError) as raised:
        await auth.request_device_code(["gpu:execute"])
    assert raised.value.code == "OIDC_005"

    idp.device_handler = lambda _request: httpx2.Response(200, text="not json")
    with pytest.raises(AuthAiError) as raised:
        await auth.request_device_code(["gpu:execute"])
    assert raised.value.code == "OIDC_005"

    idp2 = create_mock_idp()
    idp2.token_handler = lambda _request: json_response({"token_type": "Bearer"})
    auth2 = create_test_auth(idp2, client_secret=None)
    authorization = await auth2.request_device_code(["gpu:execute"])
    with (
        patch("auth_ai.device.asyncio.sleep", new=AsyncMock()),
        pytest.raises(AuthAiError) as raised,
    ):
        await auth2.poll_device_token(authorization)
    assert raised.value.code == "OIDC_005"


@pytest.mark.asyncio
async def test_maps_an_unknown_device_refusal_without_an_oauth_error() -> None:
    idp = create_mock_idp()
    idp.token_handler = lambda _request: httpx2.Response(500, text="boom")
    auth = create_test_auth(idp, client_secret=None)
    authorization = await auth.request_device_code(["gpu:execute"])
    with (
        patch("auth_ai.device.asyncio.sleep", new=AsyncMock()),
        pytest.raises(AuthAiError) as raised,
    ):
        await auth.poll_device_token(authorization)
    assert raised.value.code == "OIDC_005"
    assert raised.value.details == {"status": 500}


@pytest.mark.asyncio
async def test_rejects_an_unusable_interval_or_lifetime() -> None:
    idp = create_mock_idp()
    idp.device_handler = lambda _request: json_response(
        {
            "device_code": "device-secret-123",
            "user_code": "ABCD-EFGH",
            "verification_uri": f"{ISSUER}/device",
            "expires_in": 600,
            "interval": 0,
        }
    )
    auth = create_test_auth(idp, client_secret=None)
    with pytest.raises(AuthAiError) as raised:
        await auth.request_device_code(["gpu:execute"])
    assert raised.value.code == "OIDC_005"
    assert "device-secret-123" not in str(raised.value)


@pytest.mark.asyncio
async def test_rejects_an_interval_above_the_cap() -> None:
    idp = create_mock_idp()
    idp.device_handler = lambda _request: json_response(
        {
            "device_code": "device-secret-123",
            "user_code": "ABCD-EFGH",
            "verification_uri": f"{ISSUER}/device",
            "expires_in": 600,
            "interval": 3601,
        }
    )
    auth = create_test_auth(idp, client_secret=None)
    with pytest.raises(AuthAiError) as raised:
        await auth.request_device_code(["gpu:execute"])
    assert raised.value.code == "OIDC_005"


@pytest.mark.asyncio
async def test_rejects_an_expiry_above_the_cap() -> None:
    idp = create_mock_idp()
    idp.device_handler = lambda _request: json_response(
        {
            "device_code": "device-secret-123",
            "user_code": "ABCD-EFGH",
            "verification_uri": f"{ISSUER}/device",
            "expires_in": 86_401,
            "interval": 1,
        }
    )
    auth = create_test_auth(idp, client_secret=None)
    with pytest.raises(AuthAiError) as raised:
        await auth.request_device_code(["gpu:execute"])
    assert raised.value.code == "OIDC_005"


@pytest.mark.asyncio
async def test_caps_the_slow_down_growth_at_the_maximum() -> None:
    idp = create_mock_idp()
    idp.device_handler = lambda _request: json_response(
        {
            "device_code": "device-secret-123",
            "user_code": "ABCD-EFGH",
            "verification_uri": f"{ISSUER}/device",
            "expires_in": 86_400,
            "interval": 3_600,
        }
    )
    polls = {"count": 0}

    def token_handler(_request: RecordedRequest) -> httpx2.Response:
        polls["count"] += 1
        if polls["count"] <= 2:
            return json_response({"error": "slow_down"}, 400)
        return json_response(tokens("refresh-2"))

    idp.token_handler = token_handler
    auth = create_test_auth(idp, client_secret=None)
    authorization = await auth.request_device_code(["gpu:execute"])
    with patch("auth_ai.device.asyncio.sleep", new=AsyncMock()) as sleep:
        await auth.poll_device_token(authorization)
    assert [invocation.args[0] for invocation in sleep.await_args_list] == [3_600, 3_600, 3_600]
