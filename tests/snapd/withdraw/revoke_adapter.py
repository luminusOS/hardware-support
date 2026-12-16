import os
import re
import threading
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any

import collector
import projection
import session_stopped
import source_set
from collector import Identity as Account
from projection import RevocationError
from session_units import SYSTEM_UNITS, require_inactive

__all__ = ["Context", "RevocationError", "SystemSample", "revoke"]

BOOT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ATTEMPT = re.compile(r"[\x21-\x7e]{1,128}")

class Invocation(Enum):
    PENDING = "pending"


_ACTIVE: set[tuple] = set()
_RECEIPTS: dict[tuple, bool] = {}
_RECEIPTS_LOCK = threading.Lock()


@dataclass(frozen=True)
class Context:
    run_id: str
    boot: str
    account: Account
    attempt: str
    invocation: str | Invocation

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if (not collector.is_token(self.run_id)
                or type(self.boot) is not str or BOOT.fullmatch(self.boot) is None
                or type(self.account) is not Account
                or type(self.attempt) is not str or ATTEMPT.fullmatch(self.attempt) is None
                or (self.invocation is not Invocation.PENDING and not collector.is_token(self.invocation))):
            raise ValueError("stop context invalid")
        self.account.validate()


@dataclass(frozen=True)
class SystemSample:
    context: Context
    units: dict
    processes: list
    residue: tuple


def _require_system_stopped(sample: object, context: Context) -> None:
    if (type(sample) is not SystemSample or type(sample.context) is not Context
            or sample.context != context):
        raise ValueError("system sample malformed or from another context")
    sample.context.validate()
    require_inactive(sample.units, SYSTEM_UNITS)
    if type(sample.processes) is not list or sample.processes:
        raise ValueError("system processes remain")
    if type(sample.residue) is not tuple or sample.residue:
        raise ValueError("system residue remains")


def _require_context(read_context: Callable[[], Any], expected: Context) -> None:
    observed = read_context()
    if type(observed) is not Context or observed != expected:
        raise ValueError("stop context changed")


def _receipt_key(context: Context, identity: projection.Identity) -> tuple:
    info = os.fstat(identity.fd)
    return (context.run_id, context.boot, context.account, identity.device,
            identity.inode, identity.digest, info.st_mtime_ns)


@contextmanager
def _operation(key: tuple):
    with _RECEIPTS_LOCK:
        if key in _ACTIVE:
            raise RevocationError("revocation already in progress; projection retained")
        _ACTIVE.add(key)
    try:
        yield
    finally:
        with _RECEIPTS_LOCK:
            _ACTIVE.remove(key)


def _revoke_once(key: tuple, revoke_authorization: Callable[[], Any]) -> None:
    with _RECEIPTS_LOCK:
        if key in _RECEIPTS:
            return
    try:
        revoke_authorization()
    except Exception as error:
        raise RevocationError("revocation failed; projection retained") from error
    with _RECEIPTS_LOCK:
        _RECEIPTS[key] = True


def _forget(key: tuple) -> None:
    with _RECEIPTS_LOCK:
        _RECEIPTS.pop(key, None)


def _run_stops(stop_system: Callable[[], Any], stop_session: Callable[[], Any]) -> None:
    failures = []
    for action in (stop_system, stop_session):
        try:
            action()
        except Exception as error:  # noqa: BLE001
            failures.append(error)
    if failures:
        failure = RevocationError("stop failed; projection retained")
        for error in failures:
            failure.add_note(f"{type(error).__name__}: {error}")
        raise failure from failures[0]


def _confirm_stopped(context: Context, read_context: Callable[[], Any],
                     read_system: Callable[[], Any], read_session: Callable[[], Any],
                     verify_attempt: Callable[[Context, tuple, tuple], Any]) -> None:
    try:
        if context.invocation is Invocation.PENDING:
            observed = read_context()
            if type(observed) is not Context or not collector.is_token(observed.invocation):
                raise ValueError("missing observed invocation")
            context = replace(context, invocation=observed.invocation)
            if observed != context:
                raise ValueError("stop context changed")
        else:
            _require_context(read_context, context)
        systems, sessions = collector.collect(read_system, read_session)
        for sample in systems:
            _require_system_stopped(sample, context)
        for sample in sessions:
            session_stopped.require_stopped(sample, context.account, context.boot,
                                            context.invocation)
        _require_context(read_context, context)
        if verify_attempt(context, systems, sessions) is not True:
            raise ValueError("stop attempt not proven")
        _require_context(read_context, context)
    except Exception as error:
        raise RevocationError("stop not confirmed; projection retained") from error


def revoke(public: object, identity: projection.Identity, stop_context: Context, *,
           read_context: Callable[[], Any], read_system: Callable[[], Any],
           read_session: Callable[[], Any],
           verify_attempt: Callable[[Context, tuple, tuple], Any],
           revoke_authorization: Callable[[], Any], stop_system: Callable[[], Any],
           stop_session: Callable[[], Any],
           refresh: Callable[[], Any]) -> projection.Withdrawal:
    if type(stop_context) is not Context or type(identity) is not projection.Identity:
        raise ValueError("stop context or identity invalid")
    stop_context.validate()
    key = _receipt_key(stop_context, identity)
    with _operation(key):
        source_set.recheck(public, identity.fd)
        projection.require_published(public, identity)
        _revoke_once(key, revoke_authorization)
        _run_stops(stop_system, stop_session)
        _confirm_stopped(stop_context, read_context, read_system, read_session, verify_attempt)
        try:
            result = projection.withdraw(
                public, identity, refresh,
                before_withdraw=lambda: source_set.recheck(public, identity.fd),
                before_refresh=lambda name: source_set.recheck(public, identity.fd, name))
        except RevocationError as error:
            if error.recovery_name is not None:
                _forget(key)
            raise
        _forget(key)
        return result
