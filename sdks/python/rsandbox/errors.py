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


class BadRequestError(RSandboxError):
    pass


class UnauthorizedError(RSandboxError):
    pass


class ForbiddenError(RSandboxError):
    pass


class NotFoundError(RSandboxError):
    pass


class ConflictError(RSandboxError):
    pass


class LeaseFencedError(ConflictError):
    pass


class RateLimitError(RSandboxError):
    pass


class TimeoutError(RSandboxError):
    pass


class ServerError(RSandboxError):
    pass


def error_from_response(status_code: int, body_text: str, payload: Any = None) -> RSandboxError:
    code: str | None = None
    message = body_text.strip() or f"HTTP {status_code}"
    if isinstance(payload, dict):
        err_obj = payload.get("error")
        if isinstance(err_obj, dict):
            code = err_obj.get("code")
            if isinstance(err_obj.get("message"), str):
                message = err_obj["message"]
        elif isinstance(payload.get("message"), str):
            code = payload.get("code")
            message = payload["message"]

    if code == "LEASE_FENCED":
        return LeaseFencedError(message, status_code=status_code, code=code, payload=payload)
    if status_code == 400:
        return BadRequestError(message, status_code=status_code, code=code, payload=payload)
    if status_code == 401:
        return UnauthorizedError(message, status_code=status_code, code=code, payload=payload)
    if status_code == 403:
        return ForbiddenError(message, status_code=status_code, code=code, payload=payload)
    if status_code == 404:
        return NotFoundError(message, status_code=status_code, code=code, payload=payload)
    if status_code == 409:
        return ConflictError(message, status_code=status_code, code=code, payload=payload)
    if status_code == 429:
        return RateLimitError(message, status_code=status_code, code=code, payload=payload)
    if status_code in (408, 504):
        return TimeoutError(message, status_code=status_code, code=code, payload=payload)
    if status_code >= 500:
        return ServerError(message, status_code=status_code, code=code, payload=payload)
    return RSandboxError(message, status_code=status_code, code=code, payload=payload)
