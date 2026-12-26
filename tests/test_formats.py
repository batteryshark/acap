"""One small sample per format a harness has used. Together they keep the old formats readable.

Drop a file in formats/ to add one. Its name is the harness and the day we
first saw the format: opencode-20261222.json. The content is made up, the
structure is real. A file has:

  about    what is different from the format before it
  version  of the harness, if its records name one
  store    path -> rows of a JSONL file, or {table: rows} of a database.
           An empty table is a list of its columns.
           {"protobuf": {field number: value}} becomes bytes; other nested
           values in a table become JSON. $WORK is the project folder.
  saves    every record we expect, in order: [kind, the part of its data to compare]

Put FORBIDDEN in a value that must not be saved.
"""
from collections import Counter
from contextlib import closing, redirect_stdout
from datetime import datetime
import io
import json
from pathlib import Path
import re
import sqlite3
import sys
import unittest

from acap import archive, check, readers
from acap.scope import Scope
from tests import home
from tests.test_antigravity import pb


FORMATS = sorted((Path(__file__).parent / "formats").glob("*.json"))
SOURCES = {"opencode": ("opencode", "opencode.db"), "claude": ("claude-cli", "projects"),
           "codex": ("codex-cli", ""), "antigravity": ("antigravity-cli", "")}


def placed(value, work):
    if isinstance(value, dict):
        return {placed(k, work): placed(v, work) for k, v in value.items()}
    if isinstance(value, list):
        return [placed(v, work) for v in value]
    if isinstance(value, str):
        return value.replace("file://$WORK", work.as_uri()).replace("$WORK", str(work))
    return value


def protobuf(message):
    return pb(*((int(number), protobuf(v) if isinstance(v, dict) else v) for number, value in message.items()
                for v in (value if isinstance(value, list) else [value])))


def cell(value):
    if isinstance(value, dict) and value.keys() == {"protobuf"}:
        return protobuf(value["protobuf"])
    return json.dumps(value) if isinstance(value, (dict, list)) else value


def build(root, store):
    for name, content in store.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, list):
            path.write_text("".join(json.dumps(row) + "\n" for row in content))
            continue
        with closing(sqlite3.connect(path)) as db:
            for table, rows in content.items():
                if isinstance(rows[0], str):  # An empty table: just its columns.
                    rows, columns = [], rows
                else:
                    columns = list(dict.fromkeys(column for row in rows for column in row))
                db.execute(f'CREATE TABLE "{table}"({",".join(columns)})')
                db.executemany(f'INSERT INTO "{table}" VALUES({",".join("?" * len(columns))})',
                               [[cell(row.get(column)) for column in columns] for row in rows])
            db.commit()


def like(actual, expected):
    """The part of actual that expected talks about."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        return {key: like(actual[key], value) for key, value in expected.items() if key in actual}
    if isinstance(expected, list) and isinstance(actual, list) and len(actual) == len(expected):
        return [like(*pair) for pair in zip(actual, expected)]
    return actual


class Formats(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.home = home(self)
        self.work = self.home / "Projects/work"
        self.work.mkdir(parents=True)

    def capture(self, file, scope):
        sample = json.loads(file.read_text())
        harness = file.stem.split("-")[0]
        source, path = SOURCES[harness]
        root = self.home / file.stem
        if not root.exists():
            build(root, placed(sample["store"], self.work))
        path, store = root / path, root.with_name(f"{file.stem}-{scope.all_work}")
        for repeat in (False, True):
            counts = Counter()
            with archive.writer(store) as db:
                saved = archive.capture(db, source, readers.read(source, path, scope, counts, set()), counts,
                                        location=str(path))["saved"]
                rows = [(kind, json.loads(data)) for kind, data in db.execute(
                    "SELECT kind,data FROM revisions ORDER BY id")]
                self.assertNotIn("FORBIDDEN", repr(list(db.iterdump())))
        self.assertEqual(saved, 0, "a second capture saved something again")
        expected = placed(sample["saves"], self.work)
        self.assertEqual([kind for kind, _ in rows], [kind for kind, _ in expected])
        self.assertEqual([[kind, like(data, want)] for (kind, data), (_, want) in zip(rows, expected)], expected)
        self.assertFalse([data for kind, data in rows if kind == "unknown" or "not_understood" in data])
        return store, source, path

    def test_names(self):
        for file in FORMATS:
            harness, date = re.fullmatch(r"([a-z]+)-(\d{8})(?:-[\w-]+)?", file.stem).groups()
            datetime.strptime(date, "%Y%m%d")
            self.assertIn(harness, SOURCES)
        self.assertEqual({file.stem.split("-")[0] for file in FORMATS}, SOURCES.keys())

    def test_every_format(self):
        for file in FORMATS:
            with self.subTest(file.stem):
                self.capture(file, Scope([self.work], []))

    @unittest.skipUnless(sys.platform == "linux", "Linux desktop policy")
    def test_every_format_in_all_work_mode(self):
        for file in FORMATS:
            with self.subTest(file.stem), redirect_stdout(io.StringIO()) as out:
                store, source, path = self.capture(file, Scope(None, [], all_work=True))
                self.assertEqual((check.run(store, {source: path}), out.getvalue()), (0, ""))


if __name__ == "__main__":
    unittest.main()
