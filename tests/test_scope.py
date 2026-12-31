"""Mac policy uses a disposable home; Linux cannot emulate APFS lookup."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from acap.scope import Scope, hold
from tests import alias


class ScopeTests(unittest.TestCase):
    def test_all_work_cannot_silently_override_a_policy(self):
        for roots, excluded in (([self.projects], []), (None, [self.projects])):
            with self.assertRaises(ValueError):
                Scope(roots, excluded, all_work=True)
        with patch("sys.platform", "darwin"), self.assertRaises(ValueError):
            Scope(None, [], all_work=True)

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.projects = self.home / "Projects"
        self.projects.mkdir()
        self.enterContext(patch.object(Path, "home", return_value=self.home))

    def test_a_key_prefix_in_another_case_is_ordinary_data(self):
        scope = Scope([self.projects], [])
        self.assertIsNone(hold("/akiA0123456789abcdEF", scope, {}))
        self.assertEqual(hold("AKIA0123456789ABCDEF", scope, {}), "credential")

    @unittest.skipIf(os.name == "nt", "POSIX shell")
    def test_python_separators_are_not_root_directory_operands(self):
        scope = Scope([self.projects], [self.projects / "private"])
        def reason(script):
            return hold({"command": script}, scope, {}, str(self.projects))

        first = "python3 -B - <<'PY'\nprint(name.split('/')[0])\n"
        self.assertIsNone(reason(first + "PY\n"))
        for code in ("open('/')", "open('/outside')", "open('private/data')",
                     "name.split('/outside')", "PY\ncat /\n#"):
            self.assertEqual(reason(first + code + "\nPY"), "location", code)
        self.assertEqual(reason("cat /"), "location")

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_mac_exclusion_only_and_configured_roots_apply(self):
        with patch("sys.platform", "darwin"):
            wide = Scope([Path("/")], [])
            narrow = Scope([self.projects / "one"], [])
            all_except = Scope(None, [self.projects / "private", self.home / "Documents"])
        removed = self.projects / "one/removed"
        downloads = self.home / "Downloads/old-house"
        self.assertTrue(narrow.allows(str(removed)))
        self.assertFalse(narrow.allows(str(self.projects / "two")))
        self.assertFalse(narrow.allows(str(downloads)))
        self.assertTrue(wide.allows(str(self.projects / "two")))
        self.assertTrue(wide.allows(str(downloads)))
        self.assertTrue(all_except.allows(str(self.projects / "two")))
        self.assertTrue(all_except.allows(str(downloads)))
        self.assertFalse(all_except.allows(str(self.projects / "PRIVATE/nested")))
        self.assertFalse(all_except.allows(str(self.home / "DOCUMENTS/tax")))
        for path in (self.home / "Library", self.home / "LIBRARY/Keychains",
                     self.projects / "../Library", Path("Projects/one")):
            with self.subTest(path=path):
                self.assertFalse(wide.allows(str(path)))
                self.assertFalse(all_except.allows(str(path)))

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_mac_denials_apply_to_missing_paths_and_relay_text(self):
        with patch("sys.platform", "darwin"):
            scope = Scope([self.home], [self.projects / "Café/Infra"])
        for relative in ("_planner", "a/b/_PLANNER/history", "a/＿planner",
                         "iCloud Drive/docs", "repo/MOBILE DOCUMENTS/file",
                         "com~apple~CloudDocs/item", "CAFE\u0301/infra/private"):
            path = self.projects / relative
            with self.subTest(path=path):
                self.assertFalse(scope.allows(str(path)))
                self.assertEqual(hold({"path": relative}, scope, {}, self.projects), "location")
                self.assertEqual(hold(f"read '{path}'", scope, {}), "location")
        for relative in ("Café/Infra-old", "dev/_planner-tools", "mobile documents.txt"):
            path = self.projects / relative
            self.assertTrue(scope.allows(str(path)))
            self.assertIsNone(hold(str(path), scope, {}))
        self.assertEqual(hold("read ~/Projects/café/INFRA/config", scope, {}), "location")
        self.assertEqual(hold({"path": "~/Library/a"}, scope, {}, self.projects), "location")

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_mac_aliases_and_unreadable_components(self):
        hidden = self.projects / "_planner"
        hidden.mkdir()
        (hidden / "back").symlink_to(self.projects)
        (self.projects / "chain").symlink_to(hidden / "back")
        (self.projects / "cloud").symlink_to(self.home / "Library/Mobile Documents")
        (self.home / "outside").symlink_to(self.projects)
        (self.projects / "loop").symlink_to("loop")
        personal = self.home / "personal"
        personal.symlink_to(self.projects / "local")
        with patch("sys.platform", "darwin"):
            scope = Scope([self.home], [personal])
        for path in ("Projects/chain/x", "Projects/cloud", "outside/x",
                     "Projects/loop", "Projects/LOCAL/config"):
            with self.subTest(path=path):
                self.assertFalse(scope.allows(str(self.home / path)))
        with patch.object(Path, "lstat", side_effect=PermissionError):
            self.assertFalse(scope.allows(str(self.projects / "unknown")))

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_mac_projects_itself_must_not_redirect(self):
        self.projects.rmdir()
        self.projects.symlink_to(self.home / "Library/Mobile Documents")
        with patch("sys.platform", "darwin"):
            scope = Scope([self.home], [])
        self.assertFalse(scope.allows(str(self.projects / "repo")))

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_linux_does_not_apply_mac_rules(self):
        with patch("sys.platform", "linux"):
            scope = Scope([self.home], [self.home / "denied"])
        for relative in ("work/_planner", "work/iCloud Drive", "DENIED/child"):
            path = str(self.home / relative)
            self.assertTrue(scope.allows(path))
            self.assertIsNone(hold(path, scope, {}))
        self.assertFalse(scope.allows(str(self.home / "denied/child")))

    def test_file_uri_and_shell_operands_resolve_in_the_recorded_directory(self):
        deny = self.projects / "deny"
        deny.mkdir()
        alias(self.projects / "link", deny)
        scope = Scope([self.projects], [deny])
        for value in ({"cmd": "cat 'link/file name'"}, {"CommandLine": "cd link && cat data"},
                      {"command": ["cat", "--file=link/data"]}, {"file_path": "~/Projects/deny/secret"},
                      {"path": self.projects.as_uri() + "/%6cink/secret"},
                      {"path": "file://remote/file"}):
            self.assertEqual(hold(value, scope, {}, self.projects), "location", value)
        self.assertIsNone(hold({"cmd": "cat 'src/input.txt'"}, scope, {}, self.projects))

    def test_command_paths_respect_workdir_and_cd(self):
        pkg = self.projects / "pkg"
        deny = pkg / "private"
        deny.mkdir(parents=True)
        scope = Scope([self.projects], [deny])
        for value in (
            {"command": "cat private/notes", "workdir": str(pkg)},
            {"workdir": str(pkg), "command": "cat private/notes"},
            {"command": "cat private/notes", "workdir": "pkg"},
            {"command": "cd pkg && cat private/notes"},
        ):
            with self.subTest(value=value):
                self.assertEqual(hold(value, scope, {}, self.projects), "location")
        top_deny = self.projects / "private"
        top_deny.mkdir()
        scope_top = Scope([self.projects], [top_deny])
        self.assertIsNone(
            hold({"command": "cat private/notes", "workdir": "pkg"}, scope_top, {}, self.projects)
        )

    def test_secret_regex_avoids_ordinary_code_false_positives(self):
        scope = Scope([self.projects], [self.projects / "private"])
        for benign in (
            'char *token = strtok(line, ",");',
            'token = line.split()',
            'def parse(token: str, input_token: int) -> None:',
            'sudo: a password is required',
            'password = os.getenv("DB_PASSWORD")',
            'api_key = process.env.OPENAI_API_KEY',
            'secret = None',
        ):
            with self.subTest(benign=benign):
                self.assertIsNone(hold(benign, scope, {}))
        for real_secret in (
            'password=FORBIDDEN',
            '"password": "FORBIDDEN with spaces"',
            'API_KEY=FORBIDDEN',
            'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.abcde',
            'sk-1234567890abcdef1234567890',
            '-----BEGIN OPENSSH PRIVATE KEY-----',
        ):
            with self.subTest(real_secret=real_secret):
                self.assertEqual(hold(real_secret, scope, {}), "credential")

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_inherited_exclude_carves_out_only_the_isolated_root(self):
        untracked = self.home / "_untracked"
        target = untracked / "haunted-vr-alt"
        secret = target / "secret"
        other = untracked / "other"
        for folder in (target, secret, other):
            folder.mkdir(parents=True)
        with patch("sys.platform", "darwin"):
            scope = Scope(
                [target],
                [secret],
                external_tools=True,
                inherited_exclude=[untracked, self.home / "Documents"],
            )
        # Session admission and tool operands inside the carved-out root work.
        self.assertTrue(scope.allows(str(target)))
        self.assertTrue(scope.allows(str(target / "src/main.cpp")))
        self.assertTrue(scope.tools.allows(str(self.projects / "other")))
        self.assertIsNone(hold(f"read '{target}/AGENTS.md'", scope, {}))
        self.assertIsNone(hold("read ~/_untracked/haunted-vr-alt/AGENTS.md", scope, {}))
        self.assertIsNone(hold("read ~/_untracked-tools/file", scope, {}))
        # Siblings, prefix lookalikes, the bare parent, explicit sub-exclusions and
        # other inherited exclusions stay denied for both operands and text.
        for denied in (
            untracked,
            other,
            other / "notes.txt",
            untracked / "haunted-vr-alt-2/file",
            secret / "key",
            self.home / "Documents/tax.pdf",
        ):
            with self.subTest(denied=denied):
                self.assertFalse(scope.allows(str(denied)))
                self.assertFalse(scope.tools.allows(str(denied)))
                self.assertEqual(hold(f"cat '{denied}'", scope, {}), "location")
        for text in (
            "ls ~/_untracked",
            "cat ~/_untracked/other/file",
            "cat ~/_untracked/haunted-vr-alt-2/file",
            "cat ~/Documents/tax.pdf",
        ):
            with self.subTest(text=text):
                self.assertEqual(hold(text, scope, {}), "location")

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_inherited_exclude_exact_match_and_linux_symlink_escape(self):
        untracked = self.home / "_untracked"
        target = untracked / "game"
        sibling = untracked / "sibling"
        target.mkdir(parents=True)
        sibling.mkdir()
        (target / "escape").symlink_to(sibling)
        with patch("sys.platform", "linux"):
            exact = Scope([target], [], inherited_exclude=[target, self.home / "Documents"])
            ancestor = Scope([target], [], inherited_exclude=[untracked])
        self.assertTrue(exact.allows(str(target / "file")))
        self.assertIsNone(hold(f"read {target}/file", exact, {}))
        self.assertFalse(exact.allows(str(self.home / "Documents/a")))
        self.assertTrue(ancestor.allows(str(target / "file")))
        self.assertFalse(ancestor.allows(str(target / "escape/secret")))
        self.assertFalse(ancestor.allows(str(sibling / "secret")))

    @unittest.skipUnless(os.name == "nt", "Windows drive paths")
    def test_windows_locations(self):
        deny = self.projects / "Private"
        scope = Scope([self.projects], [deny])
        self.assertTrue(scope.allows(str(self.projects).upper()))
        self.assertTrue(scope.allows("\\\\?\\" + str(self.projects)))
        self.assertIsNone(hold({"path": self.projects.as_uri() + "/repo%20one"}, scope, {}))
        encoded = "file:///" + deny.as_posix().replace(":", "%3A")
        for item in ({"path": encoded + "/file"},
                     {"command": r"type private\file"}, str(deny).upper() + "\\file",
                     deny.as_posix().lower() + "/file", {"path": r"Private.\file"}):
            self.assertEqual(hold(item, scope, {}, self.projects), "location", item)
