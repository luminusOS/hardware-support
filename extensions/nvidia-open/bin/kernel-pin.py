import hashlib
import sys
from pathlib import Path

PINS = {
    "7.3.4-300.fc45.x86_64": "15fee909a66e996421444d42fff9a1a1555fc6689abdb45f01fe72d65dc8f59e",
    "7.3.6-300.fc45.x86_64": "7b78618384afb3bd544258f01fd221df92bfc0c446b3b61ee34857d14769910c",
}


def verify(kernel, rpm):
    if kernel not in PINS:
        raise ValueError("unsupported kernel target")
    with rpm.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != PINS[kernel]:
        raise ValueError("kernel-devel SHA-256 mismatch")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("expected kernel target and kernel-devel RPM")
        verify(sys.argv[1], Path(sys.argv[2]))
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
