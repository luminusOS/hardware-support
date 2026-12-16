import os
import shutil
from pathlib import Path

import backend
import lab_request as lab
import request
import selection


class GuestIO:
    def __init__(self, base, media=lab.MEDIA, release=Path("/etc/os-release")):
        self.base = base
        self.media = media
        self.release = release
        self.producer = str(media / "producer/producer.py")
        self.key = str(media / "fedora45.asc")
        self.rpms = tuple(str(media / "rpms" / path.name) for path in lab.RPMS)
        self.destination = str(backend.WORK / "snapd_lab-measurement.json")

    def exists(self, path):
        return os.path.lexists(path)

    def check_base(self):
        self.base.check_environment()
        selection.validate_post_transaction(self.base.observe("after"))
        self.base.check_dependencies()

    def missing_tools(self, tools):
        return [tool for tool in tools if not shutil.which(tool, path=backend.ENV["PATH"])]

    def input_hashes(self, producer, key, rpms):
        if (producer, key, rpms) != (self.producer, self.key, self.rpms):
            raise ValueError("unexpected measurement inputs")
        hashes = {name: lab.digest(path) for name, path in zip(lab.RPM_NAMES, rpms, strict=True)}
        if hashes != lab.RPM_HASHES:
            raise ValueError("RPM hash mismatch")
        for name, expected in lab.HELPER_HASHES.items():
            if lab.digest(self.media / "producer" / name) != expected:
                raise ValueError("producer helper hash mismatch")
        return {"producer": lab.digest(producer), "key": lab.digest(key), **hashes}

    def run_request(self, argv):
        expected = ("/usr/bin/python3", self.producer, "measurement-request", "--base", "/",
                    "--fedora-key", self.key, *(arg for rpm in self.rpms for arg in ("--rpm", rpm)))
        if argv != expected:
            raise ValueError("invalid producer invocation")
        before = backend.quiescent(self.base.database)
        result = self.base.run(argv)
        if backend.quiescent(self.base.database) != before or self.exists(self.destination):
            raise ValueError("base changed during measurement")
        return result.returncode, result.stdout

    def produce(self, stage):
        parse, validate = lab.load_collector(self.media / "collector")

        def validate_output(payload, hashes):
            stage("validate")
            if len(payload) > lab.MAX_REQUEST:
                return False
            document = parse(payload.decode("utf-8"))
            validate(document)
            return (document["rpms"] == lab.RPM_HASHES
                    and document["policy_sha256"] == lab.POLICY_HASH
                    and document["os_release_sha256"] == lab.digest(self.release.resolve(strict=True)))

        return request.measurement_request(
            self, validate_output, producer=self.producer, key=self.key, rpms=self.rpms,
            destination=self.destination,
        )
