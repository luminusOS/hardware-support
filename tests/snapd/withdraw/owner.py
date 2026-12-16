import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass

import projection
import revoke_adapter
import source_set

ANCHOR = "snapd-owner-anchor"
FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


@dataclass(frozen=True)
class Expectation:
    run: str
    boot: str
    version: str
    device: int
    inode: int
    size: int
    digest: str


def _validate(expected, context):
    if (type(expected) is not Expectation or type(context) is not tuple or len(context) != 3
            or any(type(value) is not str or not value for value in context)
            or (expected.run, expected.boot, expected.version) != context
            or type(expected.device) is not int or expected.device < 0
            or type(expected.inode) is not int or expected.inode <= 0
            or type(expected.size) is not int or expected.size < 4
            or type(expected.digest) is not str
            or re.fullmatch(r"[0-9a-f]{64}", expected.digest) is None):
        raise ValueError("independent expectation or context invalid")


def _roots(public, private):
    first = projection._directory(public)
    try:
        second = projection._directory(private)
        try:
            a, b = os.fstat(first), os.fstat(second)
            if a.st_dev != b.st_dev or a.st_ino == b.st_ino:
                raise ValueError("directories must be separate on one filesystem")
            return first, second
        except Exception:
            os.close(second)
            raise
    except Exception:
        os.close(first)
        raise


def _check(fd, expected, links):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode)
            or (info.st_dev, info.st_ino) != (expected.device, expected.inode)
            or info.st_nlink != links):
        raise ValueError("object identity or link count mismatch")
    projection._verify(fd, expected.size, expected.digest)


def _pair(public, private, public_name, expected, links):
    first = os.open(public_name, FLAGS, dir_fd=public)
    try:
        second = os.open(ANCHOR, FLAGS, dir_fd=private)
        try:
            _check(first, expected, links)
            _check(second, expected, links)
        finally:
            os.close(second)
        return first
    except Exception:
        os.close(first)
        raise


def pin(public, private, identity, expected, context):
    _validate(expected, context)
    public_fd, private_fd = _roots(public, private)
    try:
        fd = os.open(projection.NAME, FLAGS, dir_fd=public_fd)
        try:
            _check(identity.fd, expected, 1)
            _check(fd, expected, 1)
            if (identity.device, identity.inode, identity.size, identity.digest) != (
                    expected.device, expected.inode, expected.size, expected.digest):
                raise ValueError("publication identity mismatch")
            os.link(projection.NAME, ANCHOR, src_dir_fd=public_fd,
                    dst_dir_fd=private_fd, follow_symlinks=False)
            check = _pair(public_fd, private_fd, projection.NAME, expected, 2)
            os.close(check)
        finally:
            os.close(fd)
    finally:
        os.close(private_fd)
        os.close(public_fd)


@contextmanager
def open_pinned(public, private, expected, context):
    _validate(expected, context)
    public_fd, private_fd = _roots(public, private)
    identity = None
    try:
        fd = _pair(public_fd, private_fd, projection.NAME, expected, 2)
        identity = projection.Identity(fd, expected.device, expected.inode,
                                       expected.size, expected.digest)
        os.lseek(fd, 0, os.SEEK_SET)
        yield identity
    finally:
        try:
            if identity is not None:
                try:
                    identity.close()
                finally:
                    identity.fd = -1
        finally:
            try:
                os.close(private_fd)
            finally:
                os.close(public_fd)


def withdraw(public, private, expected, context, *, root_fd, stop_context,
             read_context, read_system, read_session, verify_attempt,
             revoke_authorization, stop_system, stop_session, refresh):
    _validate(expected, context)
    if (type(stop_context) is not revoke_adapter.Context
            or (stop_context.run_id, stop_context.boot) != context[:2]):
        raise ValueError("ownership and stop contexts differ")
    public_fd, private_fd = _roots(public, private)
    identity = None
    try:
        fd = _pair(public_fd, private_fd, projection.NAME, expected, 2)
        identity = projection.Identity(fd, expected.device, expected.inode,
                                       expected.size, expected.digest)
        source_set.inspect(root_fd, identity.fd)
        result = revoke_adapter.revoke(
            public, identity, stop_context, read_context=read_context,
            read_system=read_system, read_session=read_session,
            verify_attempt=verify_attempt, revoke_authorization=revoke_authorization,
            stop_system=stop_system, stop_session=stop_session, refresh=refresh)
        if type(result) is not projection.Withdrawal:
            raise ValueError("withdrawal not confirmed")
        recovery_fd = _pair(public_fd, private_fd, result.recovery_name, expected, 2)
        try:
            _check(identity.fd, expected, 2)
            try:
                os.stat(projection.NAME, dir_fd=public_fd, follow_symlinks=False)
            except FileNotFoundError:
                os.unlink(ANCHOR, dir_fd=private_fd)
            else:
                raise ValueError("public name unexpectedly present")
        finally:
            os.close(recovery_fd)
        return result
    finally:
        if identity is not None:
            identity.close()
        os.close(private_fd)
        os.close(public_fd)
