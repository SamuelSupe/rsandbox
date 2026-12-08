from __future__ import annotations

from typing import Any


class RSandboxError(Exception):
    """Base error raised by the rsandbox Python SDK."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        payload: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.payload = payload

    def __str__(self) -> str:
        prefix = f"[{self.code}] " if self.code else ""
        status = f" (HTTP {self.status_code})" if self.status_code is not None else ""
        return f"{prefix}{self.message}{status}"


class BadRequestError(RSandboxError): pass
class UnauthorizedError(RSandboxError): pass
class ForbiddenError(RSandboxError): pass
class NotFoundError(RSandboxError): pass
class ConflictError(RSandboxError): pass
class LeaseFencedError(ConflictError): pass
class RateLimitError(RSandboxError): pass
class TimeoutError(RSandboxError): pass
class ServerError(RSandboxError): pass

_STATUS_ERRORS: dict[int, type[RSandboxError]] = {
    400: BadRequestError, 401: UnauthorizedError, 403: ForbiddenError, 404: NotFoundError,
    408: TimeoutError, 409: ConflictError, 429: RateLimitError, 504: TimeoutError,
}


def error_from_response(status_code: int, body_text: str, payload: Any = None) -> RSandboxError:
    code: str | None = None
    message = body_text.strip() or f"HTTP {status_code}"
    if isinstance(payload, dict):
        src = payload["error"] if isinstance(payload.get("error"), dict) else payload
        if src is not payload or isinstance(src.get("message"), str):
            code = src.get("code")
            if isinstance(src.get("message"), str):
                message = src["message"]
    err_cls = LeaseFencedError if code == "LEASE_FENCED" else _STATUS_ERRORS.get(
        status_code, ServerError if status_code >= 500 else RSandboxError
    )
    return err_cls(message, status_code=status_code, code=code, payload=payload)
