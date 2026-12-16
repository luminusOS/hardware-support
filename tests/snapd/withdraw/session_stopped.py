from dataclasses import dataclass

from collector import Identity, is_token
from session_units import MANAGER_STATES, SESSION_STATES, USER_UNITS, require_inactive

STATE_KEYS = {"uid", "session", "manager", "units"}


@dataclass(frozen=True)
class Task:
    load: str | None
    active: str | None
    result: str | None
    invocation: str | None


@dataclass(frozen=True)
class Sample:
    account: Identity
    boot: str
    state: dict
    observation: tuple
    processes: list
    task: Task
    residue: tuple


def require_stopped_task(task: object, invocation: str) -> None:
    if (type(task) is not Task
            or any(type(field) is not str for field in (task.load, task.active, task.result))
            or (task.load, task.active, task.result) != ("loaded", "inactive", "success")
            or not is_token(task.invocation)
            or task.invocation != invocation):
        raise ValueError("session task is not a completed stop of this invocation")


def _require_state(sample: Sample) -> None:
    state = sample.state
    if type(state) is not dict or set(state) != STATE_KEYS:
        raise ValueError("session state malformed")
    if type(state["uid"]) is not int or state["uid"] != sample.account.uid:
        raise ValueError("session state belongs to another account")
    for key, allowed in (("session", SESSION_STATES), ("manager", MANAGER_STATES)):
        if type(state[key]) is not str or state[key] not in allowed:
            raise ValueError(f"{key} state not compatible with a confirmed stop")
    require_inactive(state["units"], USER_UNITS)


def _require_observation(sample: Sample) -> None:
    observed = sample.observation
    if (type(observed) is not tuple or len(observed) != 4
            or type(observed[0]) is not bytes or not observed[0]
            or type(observed[1]) is not int or observed[1] != sample.account.uid
            or type(observed[2]) is not int or observed[2] <= 0
            or type(observed[3]) is not bytes or not observed[3]):
        raise ValueError("session observation malformed")


def require_stopped(sample: object, account: Identity, boot: str, invocation: str) -> None:
    if type(sample) is not Sample:
        raise ValueError("session sample malformed")
    if (type(sample.account) is not Identity or sample.account != account
            or type(sample.boot) is not str or sample.boot != boot):
        raise ValueError("session sample belongs to another account or boot")
    sample.account.validate()
    _require_state(sample)
    _require_observation(sample)
    if type(sample.processes) is not list or sample.processes:
        raise ValueError("session processes remain")
    if type(sample.residue) is not tuple or sample.residue:
        raise ValueError("session residue remains")
    require_stopped_task(sample.task, invocation)
