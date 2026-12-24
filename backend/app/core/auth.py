"""Who may call the API, and which local folders they may scan."""
import hmac
import ipaddress

from fastapi import HTTPException, Request

from app.core.config import settings

_LOCAL_HOST_NAMES = {"localhost", "127.0.0.1", "::1"}


def is_local_request(request: Request) -> bool:
    """True when the connection comes from this machine."""
    host = request.client.host if request.client else ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    # Proxies may report IPv4 as ::ffff:127.0.0.1.
    return (getattr(address, "ipv4_mapped", None) or address).is_loopback


def require_auth(request: Request) -> None:
    """Require the API token, or a local request when no token is configured."""
    token = settings.api_secret_token
    if token:
        scheme, _, sent = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(sent.strip().encode(), token.encode()):
            raise HTTPException(status_code=401, detail="This server needs a valid access token.")
        return
    # The Host check stops a website from reaching this server through a
    # domain name that it points at 127.0.0.1.
    if request.url.hostname in _LOCAL_HOST_NAMES and (is_local_request(request) or settings.allow_unauthenticated):
        return
    raise HTTPException(
        status_code=401,
        detail="Access from other machines is off. Set API_SECRET_TOKEN on the server to turn it on.",
    )


def require_local_scan_allowed(request: Request) -> None:
    """Callers on other machines may scan local folders only from an allowlist."""
    if not settings.allowed_local_paths and not is_local_request(request):
        raise HTTPException(
            status_code=403,
            detail="Scanning folders on this server is off. Set ALLOWED_LOCAL_PATHS on the server to turn it on.",
        )
