import os
import stat

MAX_BYTES = 1024
RESULT = "result.txt"


def confirm_teardown(engine, container):
    if engine("wait", container) != "0":
        raise ValueError("sandbox did not exit successfully")
    if engine("rm", container) != container:
        raise ValueError("sandbox removal not confirmed")
    if engine("ps", "-aq", "--no-trunc", "--filter", f"id={container}") != "":
        raise ValueError("sandbox absence not confirmed")


def file_identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def collect(directory, confirm, upload):
    confirm()
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = os.stat(RESULT, dir_fd=dir_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or not 0 < before.st_size <= MAX_BYTES
        ):
            raise ValueError("expected a bounded, single-link regular fixture result")
        fd = os.open(
            RESULT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd
        )
    finally:
        os.close(dir_fd)
    with os.fdopen(fd, "rb") as result:
        opened = file_identity(os.fstat(result.fileno()))
        if opened != file_identity(before):
            raise ValueError("fixture result changed before opening")
        payload = result.read(MAX_BYTES + 1)
        if (
            len(payload) != before.st_size
            or file_identity(os.fstat(result.fileno())) != opened
        ):
            raise ValueError("fixture result changed during collection")
    upload(payload)
