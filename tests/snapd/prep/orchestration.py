import selection


def prepare(backend, *, confirmed):
    if confirmed is not True:
        raise ValueError("explicit disposable offline guest confirmation required")
    backend.check_environment()
    before = backend.observe("before")
    result = selection.select_support(before)
    if result.dnf_argv:
        backend.transaction((result.dnf_argv[0], "-y", *result.dnf_argv[1:]))
    backend.check_environment()
    selection.validate_post_transaction(backend.observe("after"))
