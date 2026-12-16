from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Self


class SignalCaptureCleanupError(RuntimeError):
    def __init__(
        self, primary_error: BaseException | None, cleanup_errors: tuple[BaseException, ...]
    ) -> None:
        super().__init__("signal capture cleanup failed; discard the private bus connection")
        self.primary_error = primary_error
        self.cleanup_errors = cleanup_errors
        self.discard_connection = True


@dataclass(frozen=True, slots=True)
class JobRemoved:
    job_id: int
    job_path: str
    unit_name: str
    result: str
    extra: tuple[Any, ...]
    proves_stop_success: bool = False


class GioSignalCapture:
    """Passive bounded capture of systemd JobRemoved and manager ownership."""

    def __init__(
        self,
        connection: Any,
        manager_unique_name: str,
        *,
        Gio: Any,
        GLib: Any,
        queue_limit: int = 256,
    ) -> None:
        if not manager_unique_name.startswith(":"):
            raise ValueError("manager_unique_name must be a D-Bus unique name")
        if queue_limit < 1:
            raise ValueError("queue_limit must be positive")
        self._connection = connection
        self._manager = manager_unique_name
        self._gio = Gio
        self._glib = GLib
        self._queue_limit = queue_limit
        self._context: Any = None
        self._subscription_ids: list[int] = []
        self._events: deque[JobRemoved] = deque()
        self.owner_uncertain = False
        self.discard_connection = False
        self.overflowed = False
        self._opened = False

    def open(self) -> GioSignalCapture:
        if self._opened:
            raise RuntimeError("capture window is already open")
        self._context = self._glib.MainContext()
        self._context.push_thread_default()
        try:
            self._subscription_ids.append(
                self._connection.signal_subscribe(
                    self._manager,
                    "org.freedesktop.systemd1.Manager",
                    "JobRemoved",
                    "/org/freedesktop/systemd1",
                    None,
                    self._gio.DBusSignalFlags.NONE,
                    self._on_job_removed,
                )
            )
            self._subscription_ids.append(
                self._connection.signal_subscribe(
                    "org.freedesktop.DBus",
                    "org.freedesktop.DBus",
                    "NameOwnerChanged",
                    "/org/freedesktop/DBus",
                    self._manager,
                    self._gio.DBusSignalFlags.NONE,
                    self._on_owner_changed,
                )
            )
            self._subscription_ids.append(
                self._connection.signal_subscribe(
                    "org.freedesktop.DBus",
                    "org.freedesktop.DBus",
                    "NameOwnerChanged",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.systemd1",
                    self._gio.DBusSignalFlags.NONE,
                    self._on_owner_changed,
                )
            )
        except BaseException as error:
            cleanup_errors = self.close()
            if cleanup_errors:
                raise SignalCaptureCleanupError(error, cleanup_errors) from error
            raise
        self._opened = True
        return self

    def __enter__(self) -> Self:
        return self.open()

    def __exit__(self, exc_type: object, exc_value: BaseException | None, traceback: object) -> None:
        cleanup_errors = self.close()
        if cleanup_errors:
            raise SignalCaptureCleanupError(exc_value, cleanup_errors) from exc_value

    def close(self) -> tuple[BaseException, ...]:
        errors: list[BaseException] = []
        while self._subscription_ids:
            identifier = self._subscription_ids.pop()
            try:
                self._connection.signal_unsubscribe(identifier)
            except BaseException as error:  # noqa: BLE001 - release both subscriptions and the GLib context
                self.owner_uncertain = True
                self.discard_connection = True
                errors.append(error)
        if self._context is not None:
            context, self._context = self._context, None
            try:
                context.pop_thread_default()
            except BaseException as error:  # noqa: BLE001 - release both subscriptions and the GLib context
                self.owner_uncertain = True
                self.discard_connection = True
                errors.append(error)
            finally:
                self._opened = False
        return tuple(errors)

    def _on_job_removed(
        self,
        _connection: Any,
        sender_name: str | None,
        _object_path: str,
        _interface_name: str,
        _signal_name: str,
        parameters: Any,
    ) -> None:
        if sender_name != self._manager:
            return
        values = parameters.unpack()
        job_id, job_path, unit_name, result, *extra = values
        if len(self._events) >= self._queue_limit:
            self.overflowed = True
            return
        self._events.append(
            JobRemoved(job_id, job_path, unit_name, result, tuple(extra))
        )

    def _on_owner_changed(
        self,
        _connection: Any,
        sender_name: str | None,
        _object_path: str,
        _interface_name: str,
        _signal_name: str,
        parameters: Any,
    ) -> None:
        if sender_name != "org.freedesktop.DBus":
            return
        name, old_owner, new_owner = parameters.unpack()
        if name in (self._manager, "org.freedesktop.systemd1") and old_owner != new_owner:
            self.owner_uncertain = True

    def drain(self, *, timeout: float = 0.0) -> tuple[JobRemoved, ...]:
        if not self._opened or self._context is None:
            raise RuntimeError("capture window is not open")
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("timeout must be finite and not negative")
        deadline = time.monotonic() + timeout
        iterations = 0
        while True:
            dispatched = False
            while self._context.pending():
                if timeout > 0 and time.monotonic() >= deadline:
                    raise TimeoutError("signal capture drain deadline exceeded")
                if timeout == 0 and iterations >= max(256, self._queue_limit):
                    raise TimeoutError("signal capture drain safety limit exceeded")
                self._context.iteration(False)
                iterations += 1
                dispatched = True
            if time.monotonic() >= deadline:
                break
            if not dispatched:
                time.sleep(min(0.001, max(0.0, deadline - time.monotonic())))
        events = tuple(self._events)
        self._events.clear()
        return events
