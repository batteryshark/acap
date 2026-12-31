"""Tests for bin/acap-auto-capture update-on-note wrapper."""
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
WRAPPER = ROOT / "bin" / "acap-auto-capture"


def _make_fake_acap(repo_dir: Path, script_body: str, msg: str) -> str:
    bin_dir = repo_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    acap = bin_dir / "acap"
    acap.write_text("#!/bin/sh\n" + script_body)
    acap.chmod(0o755)
    subprocess.run(["git", "-C", str(repo_dir), "add", "bin/acap"], check=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-q", "-m", msg],
        check=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        },
    )
    return subprocess.check_output(
        ["git", "-C", str(repo_dir), "rev-parse", "--short=7", "HEAD"], text=True
    ).strip()


@unittest.skipIf(os.name == "nt", "POSIX shell wrapper")
class AutoCaptureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.remote = self.base / "remote.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.remote)], check=True)
        self.work = self.base / "work"
        subprocess.run(["git", "clone", "-q", str(self.remote), str(self.work)], check=True)
        self.opt = self.base / "opt"
        self.bin_link = self.base / "local-bin" / "acap"
        self.bin_link.parent.mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def _pin(self, sha: str):
        dest = self.opt / sha
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            f"git -C {self.remote} archive {sha} | tar -x -C {dest}",
            shell=True,
            check=True,
        )
        (dest / "bin" / "acap").chmod(0o755)
        self.bin_link.unlink(missing_ok=True)
        self.bin_link.symlink_to(dest / "bin" / "acap")

    def _run(self, *args, repo=None):
        env = {
            **os.environ,
            "ACAP_REPO": str(repo or self.remote),
            "ACAP_BRANCH": "main",
            "ACAP_BIN": str(self.bin_link),
            "ACAP_OPT_DIR": str(self.opt),
        }
        return subprocess.run(
            ["/bin/sh", str(WRAPPER), *args],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_clean_run_does_not_update(self):
        v1 = _make_fake_acap(self.work, 'echo \'{"source":"opencode","gaps":0}\'\n', "v1")
        subprocess.run(["git", "-C", str(self.work), "push", "-q", "origin", "main"], check=True)
        self._pin(v1)
        _make_fake_acap(self.work, 'echo "v2"\n', "v2")
        subprocess.run(["git", "-C", str(self.work), "push", "-q", "origin", "main"], check=True)

        res = self._run()
        self.assertEqual(res.returncode, 0)
        self.assertIn(v1, os.path.realpath(self.bin_link))
        self.assertNotIn("updated", res.stderr)

    def test_note_triggers_single_update_and_retry(self):
        v1 = _make_fake_acap(
            self.work,
            'echo \'{"source":"antigravity-cli","counts":{"new: 14":1},"gaps":1}\'\nexit 3\n',
            "v1-gap",
        )
        subprocess.run(["git", "-C", str(self.work), "push", "-q", "origin", "main"], check=True)
        self._pin(v1)

        v2 = _make_fake_acap(
            self.work,
            'echo \'{"source":"antigravity-cli","counts":{"sessions":1},"gaps":0}\'\nexit 0\n',
            "v2-fixed",
        )
        subprocess.run(["git", "-C", str(self.work), "push", "-q", "origin", "main"], check=True)

        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(v2, os.path.realpath(self.bin_link))
        self.assertIn(f"updated {v1} -> {v2}", res.stderr)
        self.assertEqual(stat.S_IMODE((self.opt / v2).stat().st_mode), 0o700)

    def test_already_latest_does_not_loop(self):
        v1 = _make_fake_acap(
            self.work,
            'echo \'{"source":"antigravity-cli","counts":{"new: 99":1},"gaps":1}\'\nexit 3\n',
            "v1-still-gap",
        )
        subprocess.run(["git", "-C", str(self.work), "push", "-q", "origin", "main"], check=True)
        self._pin(v1)

        res = self._run()
        self.assertEqual(res.returncode, 3)
        self.assertEqual(res.stdout.count("antigravity-cli"), 1)
        self.assertNotIn("updated", res.stderr)

    def test_check_note_triggers_update_and_retry(self):
        v1 = _make_fake_acap(
            self.work,
            'if [ "$1" = "check" ]; then echo "note: antigravity-cli: 1 132 saved with new field"; exit 0; fi\n'
            'echo \'{"source":"antigravity-cli","gaps":0}\'\n',
            "v1-check-note",
        )
        subprocess.run(["git", "-C", str(self.work), "push", "-q", "origin", "main"], check=True)
        self._pin(v1)

        v2 = _make_fake_acap(
            self.work,
            'if [ "$1" = "check" ]; then exit 0; fi\n'
            'echo \'{"source":"antigravity-cli","gaps":0}\'\n',
            "v2-check-clean",
        )
        subprocess.run(["git", "-C", str(self.work), "push", "-q", "origin", "main"], check=True)

        res = self._run("--check")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(v2, os.path.realpath(self.bin_link))

    def test_accepts_trailing_capture_arg(self):
        v1 = _make_fake_acap(
            self.work,
            'if [ "$*" != "capture" ]; then echo "bad args: $*"; exit 2; fi\n'
            'echo \'{"source":"opencode","gaps":0}\'\n',
            "v1-args",
        )
        subprocess.run(["git", "-C", str(self.work), "push", "-q", "origin", "main"], check=True)
        self._pin(v1)

        res = self._run("capture")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
