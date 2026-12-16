from __future__ import annotations

import re
from typing import Any

from attempt import unit_name

_OWNER = re.compile(r":[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+\Z")
_PATH = re.compile(r"/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\Z")
_MANAGER_PATH = "/org/freedesktop/systemd1"
_MANAGER_INTERFACE = "org.freedesktop.systemd1.Manager"


class IssueError(RuntimeError):
    def __init__(self, message: str, *, cleanup_error: BaseException | None = None):
        super().__init__(message)
        self.discard_connection = True
        self.cleanup_error = cleanup_error


class _Issue:
    def __init__(self, connection: Any, owner: str, attempt: str, deadline_us: int,
                 Gio: Any, GLib: Any) -> None:
        if not isinstance(owner, str) or not _OWNER.fullmatch(owner):
            raise ValueError("expected unique owner")
        if type(deadline_us) is not int or deadline_us <= 0:
            raise ValueError("deadline must be a positive monotonic microsecond value")
        self.connection = connection
        self.owner = owner
        self.unit = unit_name(attempt)
        self.deadline = deadline_us
        self.gio = Gio
        self.glib = GLib
        self.used = False

    def _call(self, method: str, params: Any, signature: str) -> Any:
        remaining = self.deadline - self.glib.get_monotonic_time()
        timeout = min(remaining // 1000, 2_147_483_647)
        if timeout <= 0:
            raise TimeoutError("monotonic deadline exhausted")
        reply = self.connection.call_sync(
            self.owner, _MANAGER_PATH, _MANAGER_INTERFACE, method, params,
            self.glib.VariantType.new(signature), self.gio.DBusCallFlags.NONE,
            timeout, None,
        )
        if self.glib.get_monotonic_time() >= self.deadline:
            raise TimeoutError("monotonic deadline exhausted")
        return reply

    def __enter__(self) -> str:
        if self.used:
            raise RuntimeError("issue instance already used")
        self.used = True
        if self.deadline - self.glib.get_monotonic_time() < 1000:
            raise TimeoutError("monotonic deadline exhausted before subscription")
        try:
            self._call("Subscribe", None, "()")
            reply = self._call(
                "StartUnit", self.glib.Variant("(ss)", (self.unit, "fail")), "(o)"
            )
            values = reply.unpack()
            if (not isinstance(values, tuple) or len(values) != 1
                    or not isinstance(values[0], str) or not _PATH.fullmatch(values[0])):
                raise ValueError("invalid job path reply")
            return values[0]
        except BaseException as error:
            try:
                self._call("Unsubscribe", None, "()")
            except BaseException as cleanup_error:  # noqa: BLE001 - keep both failures
                raise IssueError("job submission and cleanup uncertain",
                                 cleanup_error=cleanup_error) from error
            raise IssueError("job submission uncertain") from error

    def __exit__(self, exc_type: object, exc_value: BaseException | None, traceback: object) -> bool:
        try:
            self._call("Unsubscribe", None, "()")
        except BaseException as cleanup_error:
            if exc_value is not None:
                raise IssueError("body and cleanup failed",
                                 cleanup_error=cleanup_error) from exc_value
            raise IssueError("cleanup failed", cleanup_error=cleanup_error) from cleanup_error
        if exc_value is not None:
            raise IssueError("job outcome uncertain after body failure") from exc_value
        return False


def issue_job(connection: Any, expected_owner: str, attempt: str, deadline_us: int,
              *, Gio: Any, GLib: Any) -> _Issue:
    return _Issue(connection, expected_owner, attempt, deadline_us, Gio, GLib)
