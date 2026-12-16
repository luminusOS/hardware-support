set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

test: test-snapd
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s extensions/nvidia-open/tests

test-snapd:
    python3 -B -m unittest discover -s extensions/snapd/tests
    for suite in tests/snapd/{collector,prep,withdraw,vm}; do python3 -B -m unittest discover -s "$suite"; done

check:
    for script in extensions/nvidia-open/bin/*.sh tests/snapd/vm/*.sh; do bash -n "$script"; done

build-nvidia archive scratch:
    bash extensions/nvidia-open/bin/build-candidate.sh {{quote(archive)}} {{quote(scratch)}}

build-nvidia-modules source kernel_devel scratch:
    bash extensions/nvidia-open/bin/build-modules.sh {{quote(source)}} {{quote(kernel_devel)}} {{quote(scratch)}}
