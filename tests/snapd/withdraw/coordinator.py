from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol

import owner
import revoke_adapter
import session_stopped
from _sources import load
from attempt import normalize_attempt, unit_name
from collector import Identity
from issuer import issue_job
from revoke_adapter import Context, Invocation, SystemSample
from session_stopped import Sample, Task
from unit_measurement import UnitMeasurement

_signals = load(
    "_snapd_lab_signals",
    "gio_signals.py",
    "d665dd19b6fd211fedaf26cc33b7c43217b6d4e48904669d71524f95c1972765",
)
_evidence = load(
    "_snapd_lab_evidence",
    "evidence.py",
    "a7b7aeb71ac85786ac039ecd1f70476c5bc7e9946e3da9f59080652294256e95",
)
GioSignalCapture = _signals.GioSignalCapture
SignalCaptureCleanupError = _signals.SignalCaptureCleanupError
Evidence = _evidence.Evidence

__all__ = [
    "AttemptExpectation",
    "SessionProbe",
    "SessionStopCoordinator",
    "StopRefused",
    "StopResult",
    "normalize_attempt",
    "unit_name",
]

_MANAGER = re.compile(r":[0-9]+\.[0-9]+\Z")
_CONTEXT = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,127}\Z")
_MICROSECONDS = 1_000_000
_POLL_SECONDS = 0.01


class StopRefused(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        discard_connection: bool = False,
        connection_closed: bool = False,
    ) -> None:
        super().__init__(message)
        self.discard_connection = discard_connection
        self.connection_closed = connection_closed


class SessionProbe(Protocol):
    def session(self) -> tuple[str, int, str]: ...

    def pair(self) -> tuple[str, str]: ...


@dataclass(frozen=True, slots=True)
class AttemptExpectation:
    run_id: str
    boot: str
    session: tuple[str, int, str]
    manager: str
    attempt: str
    unit: str
    deadline: int

    def __post_init__(self) -> None:
        for name in ("run_id", "boot"):
            value = getattr(self, name)
            if type(value) is not str or _CONTEXT.fullmatch(value) is None:
                raise ValueError(f"{name} must be a plain identifier")
        session = self.session
        if (
            type(session) is not tuple
            or len(session) != 3
            or type(session[0]) is not str
            or not session[0]
            or type(session[1]) is not int
            or session[1] <= 0
            or type(session[2]) is not str
            or not session[2]
        ):
            raise ValueError("session must be (id, positive uid, name)")
        if type(self.manager) is not str or _MANAGER.fullmatch(self.manager) is None:
            raise ValueError("manager must be a D-Bus unique name")
        if self.attempt != normalize_attempt(self.attempt):
            raise ValueError("attempt must already be normalized")
        if self.unit != unit_name(self.attempt):
            raise ValueError("unit must be derived from the attempt")
        if type(self.deadline) is not int or self.deadline <= 0:
            raise ValueError(
                "deadline must be a positive monotonic microsecond integer"
            )

    @classmethod
    def create(
        cls,
        *,
        run_id: str,
        boot: str,
        session: tuple[str, int, str],
        manager: str,
        attempt: Any,
        deadline: int,
    ) -> AttemptExpectation:
        normalized = normalize_attempt(attempt)
        return cls(
            run_id, boot, session, manager, normalized, unit_name(normalized), deadline
        )


@dataclass(frozen=True, slots=True)
class StopResult:
    evidence: Any
    invocation: bytes
    job_path: str
    unit: str
    events: tuple[dict[str, Any], ...]
    observed_at: float


class _ObservingConnection:
    def __init__(self, connection: Any, owner: str, on_start_reply: Any) -> None:
        self._connection = connection
        self._owner = owner
        self._on_start_reply = on_start_reply

    def call_sync(
        self, destination: str, path: str, interface: str, method: str, *rest: Any
    ) -> Any:
        reply = self._connection.call_sync(destination, path, interface, method, *rest)
        if destination == self._owner and method == "StartUnit":
            self._on_start_reply()
        return reply

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)


class _Flight:
    def __init__(self) -> None:
        self.removals: list[Any] = []
        self.early_removals = 0
        self.reply_time: float | None = None
        self.removed_time: float | None = None
        self.job: str | None = None


def _invocation_bytes(value: Any) -> bytes:
    if type(value) is bytes:
        return value
    if type(value) in (bytearray, list, tuple) and all(
        type(item) is int and 0 <= item <= 255 for item in value
    ):
        return bytes(value)
    raise ValueError("InvocationID is not a byte array")


class SessionStopCoordinator:
    """Single-use coordinator that runs on the owner's private bus connection."""

    def __init__(
        self,
        connection: Any,
        expectation: AttemptExpectation,
        probe: SessionProbe,
        *,
        Gio: Any,
        GLib: Any,
    ) -> None:
        if type(expectation) is not AttemptExpectation:
            raise ValueError("expectation must be an AttemptExpectation")
        self._connection = connection
        self._expectation = expectation
        self._probe = probe
        self._gio = Gio
        self._glib = GLib
        self._prior: list[dict[str, Any]] = []
        self._started = False
        self._result: StopResult | None = None
        self.discarded = False

    @property
    def result(self) -> StopResult | None:
        return self._result

    def mark_revoked(self) -> None:
        if self._started or self._prior:
            raise StopRefused("revocation must be the first recorded step")
        self._prior.append(self._event("revoked"))

    def mark_system_stopped(self) -> None:
        if self._started or [row["kind"] for row in self._prior] != ["revoked"]:
            raise StopRefused("system stop must follow revocation")
        self._prior.append(self._event("system_stopped"))

    def stop_session(self) -> StopResult:
        if self._started:
            raise StopRefused("coordinator is single-use")
        self._started = True
        if [row["kind"] for row in self._prior] != ["revoked", "system_stopped"]:
            raise StopRefused("revocation and system stop must be recorded first")
        if self._now_us() >= self._expectation.deadline:
            raise StopRefused("deadline expired before the stop was issued")
        try:
            self._result = self._execute()
        except BaseException as error:
            self._result = None
            discard = getattr(error, "discard_connection", True)
            closed = self._discard() if discard else False
            if not isinstance(error, Exception):
                raise
            if isinstance(error, StopRefused):
                error.discard_connection = discard
                error.connection_closed = closed
                if discard and not closed:
                    raise StopRefused(
                        "private connection could not be proven closed: " + str(error),
                        discard_connection=True,
                    ) from error
                raise
            raise StopRefused(
                f"stop outcome uncertain: {error}",
                discard_connection=discard,
                connection_closed=closed,
            ) from error
        return self._result

    def verify_attempt(self, expected: Any, systems: Any, sessions: Any) -> bool:
        try:
            return self._verify(expected, systems, sessions)
        except Exception:  # noqa: BLE001 - untrusted inputs; any failure must refuse
            return False

    def _verify(self, expected: Any, systems: Any, sessions: Any) -> bool:
        result, exp = self._result, self._expectation
        if result is None or self.discarded or self._now_us() > exp.deadline:
            return False
        if _evaluate(exp, result.events, result.observed_at) != result.evidence:
            return False
        if type(expected) is not Context or type(expected.account) is not Identity:
            return False
        expected.validate()
        if (
            expected.run_id != exp.run_id
            or expected.boot != exp.boot
            or expected.account.uid != exp.session[1]
            or normalize_attempt(expected.attempt) != exp.attempt
            or expected.invocation != result.invocation.hex()
        ):
            return False
        for samples in (systems, sessions):
            if type(samples) is not tuple or len(samples) != 2 or samples[0] != samples[1]:
                return False
        for system in systems:
            if type(system) is not SystemSample:
                return False
            revoke_adapter._require_system_stopped(system, expected)
        for session in sessions:
            if type(session) is not Sample or type(session.task) is not Task:
                return False
            session_stopped.require_stopped(
                session, expected.account, expected.boot, expected.invocation
            )
        return True

    def withdraw(self, public, private, expected, context, *, root_fd, account,
                 read_context, read_system, read_session, revoke_authorization,
                 stop_system, refresh):
        exp = self._expectation
        pending = Context(exp.run_id, exp.boot, account, exp.attempt, Invocation.PENDING)
        if account.uid != exp.session[1] or self._started or self._prior:
            raise StopRefused("wrong session or coordinator already used")

        def stop_after_revocation():
            self.mark_revoked()
            stop_system()
            self.mark_system_stopped()

        return owner.withdraw(
            public, private, expected, context, root_fd=root_fd, stop_context=pending,
            read_context=read_context, read_system=read_system, read_session=read_session,
            verify_attempt=self.verify_attempt, revoke_authorization=revoke_authorization,
            stop_system=stop_after_revocation, stop_session=self.stop_session, refresh=refresh,
        )

    def _now_us(self) -> int:
        return int(self._glib.get_monotonic_time())

    def _now_s(self) -> float:
        return self._now_us() / _MICROSECONDS

    def _event(self, kind: str, **fields: Any) -> dict[str, Any]:
        return {
            "kind": kind,
            "manager": self._expectation.manager,
            "time": self._now_s(),
            **fields,
        }

    def _discard(self) -> bool:
        self.discarded = True
        connection = self._connection
        try:
            close = getattr(connection, "close_sync", None)
            if close is not None:
                close(None)
            else:
                connection.close()
            return connection.is_closed() is True
        except Exception:  # noqa: BLE001 - any close failure leaves closure unproven
            return False

    def _execute(self) -> StopResult:
        exp = self._expectation
        events = list(self._prior)
        flight = _Flight()
        with GioSignalCapture(
            self._connection, exp.manager, Gio=self._gio, GLib=self._glib
        ) as capture:
            events.append(self._event("subscribed"))
            measurement = UnitMeasurement(
                self._connection,
                exp.manager,
                exp.attempt,
                exp.deadline,
                Gio=self._gio,
                GLib=self._glib,
            )
            with measurement:
                if not measurement.reference_owned or measurement.unit_path is None:
                    raise StopRefused(
                        "unit reference was not retained", discard_connection=True
                    )
                events.append(
                    self._event("referenced", unit=exp.unit, path=measurement.unit_path)
                )
                observing = _ObservingConnection(
                    self._connection,
                    exp.manager,
                    lambda: self._on_start_reply(capture, flight),
                )
                issuer = issue_job(
                    observing,
                    exp.manager,
                    exp.attempt,
                    exp.deadline,
                    Gio=self._gio,
                    GLib=self._glib,
                )
                if issuer.unit != exp.unit:
                    raise StopRefused(
                        "issuer unit differs from expectation", discard_connection=True
                    )
                events.append(self._event("submitted", unit=exp.unit))
                with issuer as job:
                    flight.job = job
                    self._await_removal(capture, flight, job)
                if capture.owner_uncertain or capture.overflowed:
                    raise StopRefused(
                        "systemd owner changed or signal capture overflowed",
                        discard_connection=True,
                    )
                samples = self._sample(measurement)
                flight.removals.extend(capture.drain(timeout=0))
            owner_uncertain, overflowed = capture.owner_uncertain, capture.overflowed
        if owner_uncertain or overflowed:
            raise StopRefused(
                "systemd owner changed or signal capture overflowed",
                discard_connection=True,
            )
        if measurement.reference_owned:
            raise StopRefused(
                "unit reference was not released", discard_connection=True
            )
        job = flight.job
        if job is None or flight.reply_time is None or flight.removed_time is None:
            raise StopRefused(
                "job lifecycle was not fully observed", discard_connection=True
            )
        self._correlate(flight, job)
        reply = {
            "kind": "reply",
            "manager": exp.manager,
            "time": flight.reply_time,
            "unit": exp.unit,
            "job": job,
        }
        removed = {
            "kind": "removed",
            "manager": exp.manager,
            "time": flight.removed_time,
            "unit": exp.unit,
            "job": job,
            "result": "done",
        }
        events.extend((removed, reply) if flight.early_removals else (reply, removed))
        try:
            rows = self._sample_rows(measurement.observations, samples)
        except (ValueError, RuntimeError) as error:
            raise StopRefused(f"unusable observation: {error}") from error
        events.extend(rows)
        observed_at = self._now_s()
        evidence = _evaluate(exp, tuple(events), observed_at)
        return StopResult(
            evidence, rows[0]["invocation"], job, exp.unit, tuple(events), observed_at
        )

    def _on_start_reply(self, capture: Any, flight: Any) -> None:
        flight.reply_time = self._now_s()
        flight.removals.extend(capture.drain(timeout=0))
        flight.early_removals = sum(
            1 for event in flight.removals if event.unit_name == self._expectation.unit
        )

    def _await_removal(self, capture: Any, flight: Any, job: str) -> None:
        exp = self._expectation
        while True:
            if any(event.job_path == job for event in flight.removals):
                flight.removed_time = (
                    flight.reply_time if flight.early_removals else self._now_s()
                )
                return
            if capture.owner_uncertain or capture.overflowed:
                flight.removed_time = self._now_s()
                return
            remaining = (exp.deadline - self._now_us()) / _MICROSECONDS
            if remaining <= 0:
                raise TimeoutError("JobRemoved was not observed before the deadline")
            flight.removals.extend(capture.drain(timeout=min(_POLL_SECONDS, remaining)))

    def _sample(
        self, measurement: Any
    ) -> list[tuple[float, tuple[str, ...], Any, Any]]:
        samples = []
        for _ in range(2):
            measurement.sample()
            jobs = measurement.pending_jobs()
            session = self._probe.session()
            pair = self._probe.pair()
            samples.append((self._now_s(), jobs, session, pair))
        return samples

    def _sample_rows(self, observations: Any, samples: Any) -> list[dict[str, Any]]:
        rows = []
        for observation, (moment, jobs, session, pair) in zip(
            observations, samples, strict=True
        ):
            rows.append(
                {
                    "kind": "sample",
                    "manager": self._expectation.manager,
                    "time": moment,
                    "unit": observation.unit_name,
                    "path": observation.unit_path,
                    "session": session,
                    "load": observation.load_state,
                    "active": observation.active_state,
                    "result": observation.service_result,
                    "invocation": _invocation_bytes(observation.invocation_id),
                    "jobs": tuple(jobs),
                    "pair": tuple(pair),
                    "referenced": True,
                }
            )
        return rows

    def _correlate(self, flight: Any, job: str) -> None:
        unit = self._expectation.unit
        ours = [event for event in flight.removals if event.unit_name == unit]
        matched = [event for event in flight.removals if event.job_path == job]
        if len(ours) != 1 or len(matched) != 1 or matched[0] is not ours[0]:
            raise StopRefused(
                "JobRemoved does not uniquely match the issued job and unit",
                discard_connection=True,
            )
        if matched[0].result != "done":
            raise StopRefused(f"job finished with result {matched[0].result!r}")


def _evaluate(expectation: AttemptExpectation, events: Any, observed_at: float) -> Any:
    try:
        return _evidence.evaluate(
            events,
            attempt=expectation.attempt,
            manager=expectation.manager,
            session=expectation.session,
            deadline=expectation.deadline / _MICROSECONDS,
            observed_at=observed_at,
        )
    except ValueError as error:
        raise StopRefused(f"evidence rejected: {error}") from error
