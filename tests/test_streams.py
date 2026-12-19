from collections import Counter
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from acap.readers import streams
from tests import alias


class Streams(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.counts = Counter()

    def test_bad_rows_do_not_shift_positions_or_hide_a_torn_tail(self):
        path = self.home / "session.jsonl"
        path.write_bytes(b'{"id":1}\nnot-json\n{"id":3}\n{"id":')
        self.assertEqual(list(streams.json_rows(path, self.counts)), [(1, {"id": 1}), (3, {"id": 3})])
        self.assertEqual(self.counts, {"unreadable": 1, "partial_tail": 1})
        with path.open("ab") as f:
            f.write(b'4}\n')
        self.counts.clear()
        self.assertEqual(list(streams.json_rows(path, self.counts))[-1], (4, {"id": 4}))
        self.assertEqual(self.counts, {"unreadable": 1})

    def test_no_link_following(self):
        other = self.home / "other"
        other.write_text('{"text":"unrelated"}\n')
        link = self.home / "link.jsonl"
        alias(link, other)
        self.assertEqual(list(streams.json_rows(link, self.counts)), [])
        self.assertTrue(self.counts)

    def test_busy_lead_keeps_only_the_inspected_prefix(self):
        path = self.home / "lead.jsonl"
        path.write_bytes(b'{"n":1}\n{"n":2}\n')
        blocks = []
        inspected = list(streams.json_rows(path, self.counts, record=blocks))
        with path.open("ab") as f:
            f.write(b'{"n":3}\n')
        self.assertEqual(list(streams.json_rows(path, self.counts, verify=blocks)), inspected)
        self.assertEqual(self.counts, {"changed_during_scan": 1})
        path.write_bytes(b'{"n":0}\n{"n":2}\n')
        self.assertEqual(list(streams.json_rows(path, self.counts, verify=blocks)), [])
        self.assertEqual(self.counts, {"changed_during_scan": 2})

    def test_concatenated_frames_and_truncation(self):
        # Independent zstd frame for one JSONL row.
        frame = bytes.fromhex("28b52ffd200d6900007b226964223a226f6e65227d0a")
        path = self.home / "rollout.jsonl.zst"
        codecs = [streams.zstd] if streams.zstd else []
        if shutil.which("zstd"):
            codecs.append(None)
        if not codecs:
            self.skipTest("needs Python 3.14 or zstd")
        for codec in codecs:
            with patch.object(streams, "zstd", codec):
                path.write_bytes(frame * 2)
                self.counts.clear()
                rows = list(streams.json_rows(path, self.counts))
                self.assertEqual(rows, [(1, {"id": "one"}), (2, {"id": "one"})])
                self.assertFalse(self.counts)
                path.write_bytes(frame[:-2])
                list(streams.json_rows(path, self.counts))
                self.assertEqual(self.counts["unreadable_stream"], 1)
