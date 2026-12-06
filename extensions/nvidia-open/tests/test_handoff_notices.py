import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from candidate_archive_fixture import load

notices = load("hosted-handoff-notices.py")


class NoticeTests(unittest.TestCase):
    def test_source_copying_requires_one_safe_regular_matching_member(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, dest = root / "source.tar.gz", root / "copying"
            data = b"copying"
            digest = hashlib.sha256(data).hexdigest()
            for names, symlink, expected in [
                (["source/COPYING"], False, True),
                (["source/COPYING", "other/COPYING"], False, False),
                (["../COPYING"], False, False),
                (["source/COPYING"], True, False),
                (["source/OTHER"], False, False),
            ]:
                with self.subTest(names=names, symlink=symlink):
                    with tarfile.open(archive, "w:gz") as tar:
                        for name in names:
                            member = tarfile.TarInfo(name)
                            member.type = tarfile.SYMTYPE if symlink else tarfile.REGTYPE
                            member.size = 0 if symlink else len(data)
                            tar.addfile(member, None if symlink else io.BytesIO(data))
                    if expected:
                        with self.assertRaises(ValueError):
                            notices.extract_copying(archive, dest, "0" * 64)
                        self.assertFalse(dest.exists())
                        notices.extract_copying(archive, dest, digest)
                        self.assertEqual(dest.read_bytes(), data)
                        dest.unlink()
                    else:
                        with self.assertRaises(ValueError):
                            notices.extract_copying(archive, dest, digest)
                        self.assertFalse(dest.exists())

    def test_matching_files_and_rejection_of_symlinks_and_bad_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "html").mkdir()
            (root / "supported-gpus").mkdir()
            pins = {}
            for name, relative in notices.VENDOR_NOTICES.items():
                path = root / relative
                path.write_bytes(name.encode())
                pins[name] = hashlib.sha256(name.encode()).hexdigest()
            result = notices.validate_vendor_notices(root, pins)
            self.assertEqual(set(result), set(notices.VENDOR_NOTICES))
            with self.assertRaises(ValueError):
                notices.validate_vendor_notices(root, pins | {"NVIDIA-LICENSE": "0" * 64})
            (root / "LICENSE").unlink()
            (root / "LICENSE").symlink_to(root / "html/acknowledgements.html")
            with self.assertRaises(ValueError):
                notices.validate_vendor_notices(root, pins)
