import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import exercise


class ExerciseTests(unittest.TestCase):
    def test_effective_feature_requires_an_exact_boolean(self):
        for state in (True, False):
            response = '{"id":"snapd","enabled":' + str(state).lower() + '}'
            with patch.object(exercise, "run", return_value=response):
                self.assertIs(exercise.feature_enabled(), state)
        for response in ('{}', '{"id":"other","enabled":true}', '{"id":"snapd","enabled":0}'):
            with patch.object(exercise, "run", return_value=response), self.assertRaises(ValueError):
                exercise.feature_enabled()

    def test_early_exit_is_not_readiness(self):
        with self.assertRaisesRegex(ValueError, "exited early"):
            exercise.wait_for(lambda: False, 30, Mock())

    def test_first_boot_cannot_prove_persistence(self):
        with tempfile.TemporaryDirectory() as root:
            boot = Path(root) / "boot"
            boot.write_text("4b5b1391-86a0-4978-ab8a-cb462fd2074b\n")
            with patch.object(exercise.backend.Backend, "check_environment"), \
                    patch.object(exercise, "PREVIOUS", boot), patch.object(exercise, "BOOT", boot), \
                    patch.object(exercise, "step") as step, self.assertRaisesRegex(ValueError, "boot"):
                exercise.recheck()
            step.assert_not_called()

    def test_mismatch_before_projection_does_not_load_policy(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root)
            bad = work / "transfer"
            bad.write_text("corrupt")
            with patch.object(exercise.backend.Backend, "check_environment"), \
                    patch.object(exercise.sys, "path", []), patch.object(exercise, "WORK", work), \
                    patch.object(exercise, "TRANSFER", bad), patch.object(exercise, "run") as run, \
                    patch.object(exercise, "feature_enabled", return_value=True), \
                    patch.object(exercise.lab, "digest", side_effect=[exercise.lab.POLICY_HASH, "bad"]), \
                    self.assertRaisesRegex(ValueError, "transfer mismatch"):
                exercise.watch({"sha256": "expected"})
            run.assert_not_called()
