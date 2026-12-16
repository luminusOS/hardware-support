from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Self

from attempt import unit_name

BUS_NAME = "org.freedesktop.systemd1"
MANAGER_PATH = "/org/freedesktop/systemd1"
MANAGER_INTERFACE = "org.freedesktop.systemd1.Manager"
DBUS_PATH = "/org/freedesktop/DBus"
DBUS_INTERFACE = "org.freedesktop.DBus"
PROPERTIES_INTERFACE = "org.freedesktop.DBus.Properties"
UNIT_INTERFACE = "org.freedesktop.systemd1.Unit"
SERVICE_INTERFACE = "org.freedesktop.systemd1.Service"
_UNIQUE_NAME = re.compile(r"^:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")


class MeasurementError(RuntimeError):
    def __init__(self, message: str, *, discard_connection: bool) -> None:
        super().__init__(message)
        self.discard_connection = discard_connection


class MeasurementDeadlineExceeded(MeasurementError):
    pass


@dataclass(frozen=True, slots=True)
class UnitObservation:
    unit_name: str
    unit_path: str
    load_state: Any
    active_state: Any
    invocation_id: Any
    service_result: Any
    manager_owner: str


class UnitMeasurement:
    def __init__(
        self,
        connection: Any,
        owner: str,
        attempt: str,
        deadline_us: int,
        *,
        Gio: Any,
        GLib: Any,
    ) -> None:
        if not _UNIQUE_NAME.fullmatch(owner):
            raise ValueError("expected a unique D-Bus name")
        if type(deadline_us) is not int or deadline_us <= 0:
            raise ValueError("expected a positive monotonic deadline")
        self._connection = connection
        self._owner = owner
        self._unit_name = unit_name(attempt)
        self._gio = Gio
        self._glib = GLib
        self._deadline_us = deadline_us
        self._unit_path: str | None = None
        self._reference_owned = False
        self._open = False
        self._entered_once = False
        self._ambiguous = False
        self._sample_count = 0
        self._pending: list[UnitObservation] = []
        self._observations: tuple[UnitObservation, UnitObservation] | None = None

    @property
    def unit_path(self) -> str | None:
        return self._unit_path

    @property
    def reference_owned(self) -> bool:
        return self._reference_owned

    def pending_jobs(self) -> tuple[str, ...]:
        if not self._open:
            raise RuntimeError("measurement is not open")
        try:
            self._check_owner()
            reply = self._call(
                self._owner,
                MANAGER_PATH,
                MANAGER_INTERFACE,
                "ListJobs",
                None,
                "(a(usssoo))",
            )
            rows = reply.unpack()[0]
            names = tuple(row[1] for row in rows)
            if any(type(name) is not str or not name for name in names):
                raise ValueError("ListJobs returned an invalid unit name")
            return names
        except Exception as error:
            self._ambiguous = True
            if isinstance(error, MeasurementError):
                raise
            raise MeasurementError(
                f"job listing failed; discard the private bus connection: {error}",
                discard_connection=True,
            ) from error

    @property
    def observations(self) -> tuple[UnitObservation, UnitObservation]:
        if self._observations is None:
            raise RuntimeError("observations are unavailable")
        return self._observations

    def __enter__(self) -> Self:
        if self._entered_once:
            raise RuntimeError("measurement instances are single-use")
        self._entered_once = True
        try:
            self._check_owner()
            loaded = self._call(
                self._owner, MANAGER_PATH, MANAGER_INTERFACE, "LoadUnit",
                self._variant("(s)", (self._unit_name,)),
                "(o)",
            )
            self._unit_path = loaded.unpack()[0]
            self._call(
                self._owner, MANAGER_PATH, MANAGER_INTERFACE, "RefUnit",
                self._variant("(s)", (self._unit_name,)),
                "()",
            )
            self._reference_owned = True
            self._open = True
            return self
        except Exception as error:
            if isinstance(error, MeasurementError):
                raise
            raise MeasurementError(
                f"unit setup failed; discard the private bus connection: {error}",
                discard_connection=True,
            ) from error

    def sample(self) -> None:
        if not self._open or self._unit_path is None:
            raise RuntimeError("measurement is not open")
        if self._sample_count >= 2:
            raise RuntimeError("at most two samples are supported")
        try:
            values = (
                self._get_property(UNIT_INTERFACE, "LoadState"),
                self._get_property(UNIT_INTERFACE, "ActiveState"),
                self._get_property(UNIT_INTERFACE, "InvocationID"),
                self._get_property(SERVICE_INTERFACE, "Result"),
            )
            self._sample_count += 1
            self._pending.append(UnitObservation(
                self._unit_name,
                self._unit_path,
                *values,
                manager_owner=self._owner,
            ))
        except Exception as error:
            self._ambiguous = True
            if isinstance(error, MeasurementError):
                raise
            raise MeasurementError(
                f"property sampling failed; discard the private bus connection: {error}",
                discard_connection=True,
            ) from error

    def __exit__(self, exc_type: object, exc_value: BaseException | None, traceback: object) -> bool:
        cleanup_error: Exception | None = None
        try:
            if self._reference_owned:
                try:
                    self._check_owner()
                except Exception as error:  # noqa: BLE001 - discard the connection on uncertain cleanup
                    self._ambiguous = True
                    cleanup_error = error
                if cleanup_error is None:
                    try:
                        self._call(
                            self._owner, MANAGER_PATH, MANAGER_INTERFACE, "UnrefUnit",
                            self._variant("(s)", (self._unit_name,)),
                            "()",
                        )
                    except Exception as error:  # noqa: BLE001 - discard the connection on uncertain cleanup
                        self._ambiguous = True
                        cleanup_error = error
                    else:
                        self._reference_owned = False
        finally:
            self._open = False
        if exc_value is not None:
            if isinstance(exc_value, MeasurementError) and self._ambiguous:
                exc_value.discard_connection = True
                exc_value.cleanup_error = cleanup_error
            elif cleanup_error is not None or self._ambiguous:
                error = MeasurementError(
                    f"cleanup failed: {cleanup_error}; discard the private bus connection",
                    discard_connection=True,
                )
                error.cleanup_error = cleanup_error
                raise error from exc_value
            self._pending.clear()
            return False
        if cleanup_error is not None or self._ambiguous:
            detail = cleanup_error or "measurement had an ambiguous D-Bus outcome"
            raise MeasurementError(
                f"{detail}; discard the private bus connection",
                discard_connection=True,
            ) from cleanup_error
        if len(self._pending) == 2:
            self._observations = (self._pending[0], self._pending[1])
        self._pending.clear()
        return False

    def _get_property(self, interface: str, name: str) -> Any:
        assert self._unit_path is not None
        reply = self._call(
            self._owner, self._unit_path, PROPERTIES_INTERFACE, "Get",
            self._variant("(ss)", (interface, name)),
            "(v)",
        )
        value = reply.unpack()[0]
        return value.unpack() if hasattr(value, "unpack") else value

    def _check_owner(self) -> None:
        reply = self._call(
            "org.freedesktop.DBus", DBUS_PATH, DBUS_INTERFACE, "GetNameOwner",
            self._variant("(s)", (BUS_NAME,)),
            "(s)",
        )
        actual_owner = reply.unpack()[0]
        if actual_owner != self._owner:
            self._ambiguous = True
            raise MeasurementError(
                f"systemd owner changed from {self._owner} to {actual_owner}; "
                "discard the private bus connection",
                discard_connection=True,
            )

    def _call(
        self,
        destination: str,
        path: str,
        interface: str,
        method: str,
        parameters: Any,
        reply_signature: str,
    ) -> Any:
        remaining_us = self._deadline_us - self._glib.get_monotonic_time()
        if remaining_us <= 0:
            self._ambiguous = self._ambiguous or self._reference_owned
            raise MeasurementDeadlineExceeded(
                "measurement deadline exceeded; discard the private bus connection",
                discard_connection=self._ambiguous,
            )
        timeout_msec = max(1, math.ceil(remaining_us / 1_000))
        try:
            reply = self._connection.call_sync(
                destination,
                path,
                interface,
                method,
                parameters,
                self._glib.VariantType.new(reply_signature),
                self._gio.DBusCallFlags.NONE,
                timeout_msec,
                None,
            )
        except Exception:
            self._ambiguous = True
            raise
        if self._glib.get_monotonic_time() >= self._deadline_us:
            self._ambiguous = True
            raise MeasurementDeadlineExceeded(
                "measurement deadline exceeded; discard the private bus connection",
                discard_connection=self._ambiguous,
            )
        return reply

    def _variant(self, signature: str, value: tuple[Any, ...]) -> Any:
        return self._glib.Variant(signature, value)
