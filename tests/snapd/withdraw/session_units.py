INACTIVE = "inactive"

SESSION_STATES = ("active", "online")
MANAGER_STATES = ("active",)
SYSTEM_UNITS = ("snapd.socket", "snapd.service", "snapd.seeded.service")
USER_UNITS = ("snapd.session-agent.socket", "snapd.session-agent.service")


def require_inactive(states: object, units: tuple[str, ...]) -> None:
    if type(states) is not dict or set(states) != set(units):
        raise ValueError("unit set differs from the expected units")
    if any(type(state) is not str or state != INACTIVE for state in states.values()):
        raise ValueError("unit not inactive")
