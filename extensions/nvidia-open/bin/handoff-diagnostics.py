import re

STAGES = frozenset({
    "docker_build", "docker_run", "rpm_verify", "vendor_extract",
    "recipe_build", "candidate_build", "candidate_notices", "candidate_assemble",
    "candidate_pack", "candidate_relay", "candidate_run",
})


class StageFailure(Exception):
    def __init__(self, stage, rc):
        if stage not in STAGES or type(rc) is not int or not -255 <= rc <= 255 or rc == 0:
            stage, rc = "candidate_run", 1
        self.stage, self.rc = stage, rc
        super().__init__(f"stage={stage} rc={rc}")


def parse(data):
    if isinstance(data, bytes):
        try:
            data = data.decode("ascii")
        except UnicodeDecodeError:
            return None
    if not isinstance(data, str):
        return None
    match = re.fullmatch(r"stage=([a-z_]+) rc=(-?[0-9]{1,3})\n", data)
    if not match or match[1] not in STAGES:
        return None
    rc = int(match[2])
    if not -255 <= rc <= 255 or rc == 0:
        return None
    return StageFailure(match[1], rc)
