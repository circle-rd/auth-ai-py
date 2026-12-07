"""OAuth 2.0 Device Authorization Grant (RFC 8628) for public clients."""

from __future__ import annotations

import asyncio
import time
import weakref
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .errors import ERR, AuthAiError
from .token_endpoint import ProviderEndpoints, TokenResponse, to_token_set

if TYPE_CHECKING:
    from collections.abc import Sequence

    import httpx2

    from .provider import Provider
    from .types import TokenSet

DEVICE_GRANT_TYPE: Final = "urn:ietf:params:oauth:grant-type:device_code"
DEFAULT_INTERVAL_SECONDS: Final = 5
SLOW_DOWN_ADDITION_SECONDS: Final = 5


class _DeviceAuthorizationBody(BaseModel):
    """RFC 8628 §3.2 answer of the device authorization endpoint."""

    model_config = ConfigDict(extra="allow", frozen=True)

    device_code: str = Field(repr=False)
    user_code: str
    verification_uri: str
    verification_uri_complete: str | None = None
    expires_in: int
    interval: int = DEFAULT_INTERVAL_SECONDS


@dataclass(frozen=True, slots=True, eq=False, weakref_slot=True)
class DeviceAuthorization:
    """What the user approves.

    The device code is deliberately absent: it lives in a module-private weak
    registry keyed by this object, so it cannot leak through `repr`, a log line
    or an error.
    """

    user_code: str
    verification_uri: str
    verification_uri_complete: str | None
    expires_in: int
    #: Unix seconds at which the server stops accepting the code.
    expires_at: int
    #: Polling interval the server asked for, in seconds.
    interval: int


_PENDING: weakref.WeakKeyDictionary[DeviceAuthorization, tuple[str, str | None]] = (
    weakref.WeakKeyDictionary()
)


async def request_device_code(
    endpoints: ProviderEndpoints,
    provider: Provider,
    scopes: Sequence[str],
    *,
    resource: str | None = None,
) -> DeviceAuthorization:
    """Starts the device flow; OIDC_004 when the provider advertises no endpoint."""
    endpoint = provider.metadata.device_authorization_endpoint
    if endpoint is None:
        raise ERR.OIDC_004("The provider advertises no device_authorization_endpoint")

    form: dict[str, str] = {"scope": " ".join(scopes)}
    if resource is not None:
        form["resource"] = resource
    response = await endpoints.post(endpoint, form)
    body = _json_object(response)
    if not response.is_success:
        raise _rejection(response, body)
    try:
        parsed = _DeviceAuthorizationBody.model_validate(body)
    except ValidationError as err:
        raise ERR.OIDC_005("The device authorization response has an unexpected shape") from err

    authorization = DeviceAuthorization(
        user_code=parsed.user_code,
        verification_uri=parsed.verification_uri,
        verification_uri_complete=parsed.verification_uri_complete,
        expires_in=parsed.expires_in,
        expires_at=int(time.time()) + parsed.expires_in,
        interval=parsed.interval,
    )
    _PENDING[authorization] = (parsed.device_code, resource)
    return authorization


async def poll_device_token(
    endpoints: ProviderEndpoints,
    provider: Provider,
    authorization: DeviceAuthorization,
    *,
    cancel: asyncio.Event | None = None,
) -> TokenSet:
    """Polls until approval, denial or expiry.

    Follows the server interval, adds five seconds on `slow_down`, and stops on
    `access_denied`, `expired_token` or `expires_in`. Cancellable through
    `cancel` or, idiomatically, by cancelling the awaiting task.
    """
    pending = _PENDING.get(authorization)
    if pending is None:
        raise ERR.OIDC_005("Unknown or already consumed device authorization")
    device_code, resource = pending
    deadline = time.monotonic() + authorization.expires_in
    interval = authorization.interval

    while True:
        await _wait(interval, cancel)
        if time.monotonic() > deadline:
            _PENDING.pop(authorization, None)
            raise ERR.OIDC_005("Device authorization expired")

        form: dict[str, str] = {
            "grant_type": DEVICE_GRANT_TYPE,
            "device_code": device_code,
        }
        if resource is not None:
            form["resource"] = resource
        response = await endpoints.post(provider.metadata.token_endpoint, form)
        body = _json_object(response)
        if response.is_success:
            try:
                _PENDING.pop(authorization, None)
                return to_token_set(TokenResponse.model_validate(body))
            except ValidationError as err:
                raise ERR.OIDC_005("The token response has an unexpected shape") from err

        error = body.get("error") if body else None
        if error == "authorization_pending":
            continue
        if error == "slow_down":
            interval += SLOW_DOWN_ADDITION_SECONDS
            continue
        _PENDING.pop(authorization, None)
        raise _rejection(response, body)


async def _wait(interval: int, cancel: asyncio.Event | None) -> None:
    if cancel is None:
        await asyncio.sleep(interval)
        return
    if cancel.is_set():
        raise ERR.OIDC_005("Device authorization polling was cancelled")
    try:
        await asyncio.wait_for(cancel.wait(), timeout=interval)
    except TimeoutError:
        return
    raise ERR.OIDC_005("Device authorization polling was cancelled")


def _json_object(response: httpx2.Response) -> dict[str, Any] | None:
    try:
        body = response.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _rejection(response: httpx2.Response, body: dict[str, Any] | None) -> AuthAiError:
    status = response.status_code
    error = body.get("error") if body else None
    if body and isinstance(error, str):
        return ERR.OIDC_005(
            f"Device authorization rejected: {error}",
            details={"oauthError": error, "status": status},
        )
    return ERR.OIDC_005(
        f"Device authorization answered HTTP {status}",
        details={"status": status},
    )
