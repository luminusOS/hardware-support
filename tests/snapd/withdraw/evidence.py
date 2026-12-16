import math
import re
from dataclasses import dataclass

WATCHER = "luminusos-snapd-session-disabled.service"
UNIT_PREFIX = "luminusos-snapd-stop@"
PAIR = ("snapd.session-agent.socket", "snapd.session-agent.service")


@dataclass(frozen=True)
class Evidence:
    unit: str
    job: str
    invocation: str


def evaluate(events, *, attempt, manager, session, deadline, observed_at):
    if (type(attempt) is not str or re.fullmatch(r"[0-9a-f]{32}", attempt) is None
            or type(manager) is not str
            or re.fullmatch(r":[0-9]+\.[0-9]+", manager) is None
            or type(session) is not tuple or len(session) != 3
            or type(session[0]) is not str or not session[0]
            or type(session[1]) is not int or session[1] <= 0
            or type(session[2]) is not str or not session[2]
            or type(deadline) not in (int, float) or not math.isfinite(deadline)
            or type(observed_at) not in (int, float) or not math.isfinite(observed_at)
            or not 0 <= observed_at <= deadline
            or not isinstance(events, (list, tuple))):
        raise ValueError("invalid inputs")
    unit = f"{UNIT_PREFIX}{attempt}.service"
    orders = (
        ("revoked", "system_stopped", "subscribed", "referenced", "submitted",
         "removed", "reply", "sample", "sample"),
        ("revoked", "system_stopped", "subscribed", "referenced", "submitted",
         "reply", "removed", "sample", "sample"),
    )
    if any(type(row) is not dict for row in events):
        raise ValueError("invalid event")
    kinds = tuple(row.get("kind") for row in events)
    if kinds not in orders:
        raise ValueError("missing, repeated or out-of-order evidence")
    fields = {
        "revoked": set(), "system_stopped": set(), "subscribed": set(),
        "referenced": {"unit", "path"}, "submitted": {"unit"},
        "reply": {"unit", "job"}, "removed": {"unit", "job", "result"},
        "sample": {"unit", "path", "session", "load", "active", "result",
                   "invocation", "jobs", "pair", "referenced"},
    }
    previous = 0
    for row in events:
        if (set(row) != fields[row["kind"]] | {"kind", "manager", "time"}
                or row["manager"] != manager
                or type(row["time"]) not in (int, float)
                or not math.isfinite(row["time"])
                or not previous <= row["time"] <= observed_at):
            raise ValueError("invalid context or deadline")
        previous = row["time"]
    indexed = {row["kind"]: row for row in events if row["kind"] != "sample"}
    reference = indexed["referenced"]
    path = reference["path"]
    if (reference["unit"] != unit or type(path) is not str
            or re.fullmatch(r"/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+", path) is None
            or indexed["submitted"]["unit"] != unit):
        raise ValueError("reference mismatch")
    reply, removed = indexed["reply"], indexed["removed"]
    job = reply["job"]
    if (reply["unit"] != unit or removed["unit"] != unit
            or type(job) is not str
            or re.fullmatch(r"/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+", job) is None
            or removed["job"] != job or removed["result"] != "done"):
        raise ValueError("job mismatch")
    first, second = events[-2:]
    for row in (first, second):
        invocation = row["invocation"]
        jobs = row["jobs"]
        if (row["unit"] != unit or row["path"] != path or row["session"] != session
                or row["referenced"] is not True
                or row["load"] != "loaded" or row["active"] != "inactive"
                or row["result"] != "success"
                or type(invocation) is not bytes or len(invocation) != 16
                or not any(invocation)
                or type(jobs) is not tuple
                or any(type(name) is not str or not name for name in jobs)
                or any(name in jobs for name in (unit, WATCHER, *PAIR))
                or row["pair"] != ("inactive", "inactive")):
            raise ValueError("sample incomplete")
    if first["invocation"] != second["invocation"]:
        raise ValueError("invocation changed")
    return Evidence(unit, job, first["invocation"].hex())
