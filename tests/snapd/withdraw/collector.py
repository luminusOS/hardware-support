import copy
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

HEX32 = re.compile(r"[0-9a-f]{32}")
NULL_HEX32 = "0" * 32


class IncoherentSamples(ValueError):
    pass


def is_token(value: object) -> bool:
    return type(value) is str and HEX32.fullmatch(value) is not None and value != NULL_HEX32


@dataclass(frozen=True)
class Identity:
    account_id: str
    uid: int
    gid: int
    home: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if (not is_token(self.account_id)
                or type(self.uid) is not int or self.uid <= 0
                or type(self.gid) is not int or self.gid <= 0
                or type(self.home) is not str or not self.home.startswith("/")
                or "\0" in self.home):
            raise ValueError("account identity invalid")


def collect(read_system: Callable[[], Any], read_session: Callable[[], Any]) -> tuple[tuple, tuple]:
    first_system = copy.deepcopy(read_system())
    second_system = copy.deepcopy(read_system())
    first_session = copy.deepcopy(read_session())
    second_session = copy.deepcopy(read_session())
    if first_system != second_system:
        raise IncoherentSamples("system samples diverge")
    if first_session != second_session:
        raise IncoherentSamples("session samples diverge")
    return (first_system, second_system), (first_session, second_session)
