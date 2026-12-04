"""Request-local write capabilities; never acquire, renew, or cache a lease."""

from contextlib import contextmanager
from contextvars import ContextVar
from collections.abc import Iterator

_write_token: ContextVar[str | None] = ContextVar("ghidra_write_token", default=None)


def current_token() -> str | None:
    return _write_token.get()


@contextmanager
def use_token(write_token: str | None) -> Iterator[None]:
    """Bind one caller's capability only for its synchronous dispatch scope."""
    marker = _write_token.set(write_token)
    try:
        yield
    finally:
        _write_token.reset(marker)


def safe_error(error: Exception) -> str:
    """Do not echo capabilities included in transport exception messages."""
    text = str(error)
    token = current_token()
    return text.replace(token, "[REDACTED]") if token else text
