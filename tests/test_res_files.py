"""RES layout regressions using synthetic files and public metadata only."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from tools import check_res_files as res

ROOT = Path(__file__).resolve().parents[1]


def header(count):
    return res.RECORD.pack(b"RES", 6, 65535, count)


def entry(name, content):
    return res.ENTRY.pack(name, len(content)) + content


class TestResourceLayout(unittest.TestCase):
    def setUp(self):
        self.first = entry(b"A:\\one", b"abc")
        self.second = entry(b"A:\\two", b"xyz123")
        self.prefix = res.RECORD.pack(b"EXAMPLE", 4, 0, 4) + b"test"
        self.body = self.first + self.second

    def test_count_is_not_size_and_no_interfile_alignment(self):
        raw = self.prefix + header(2) + self.body + b"tail"
        start = res.locate_res(raw)
        self.assertEqual(start, len(self.prefix))
        rows, end = res.parse_resources(raw, start)
        self.assertEqual([r["size"] for r in rows], [3, 6])
        self.assertEqual(rows[1]["header_offset"], start + 16 + 36 + 3)
        self.assertEqual(rows[1]["sha256"], sha256(b"xyz123").hexdigest())
        self.assertEqual(raw[end:], b"tail")
        single, stop = res.parse_resources(header(1) + self.body, 0)
        self.assertEqual(len(single), 1)
        self.assertEqual(stop, 16 + len(self.first))

    def test_reject_malformed_entries(self):
        for data in (header(0), header(99) + self.body, header(2) + self.body[:-1],
                     header(2) + self.first + self.second[:34],
                     header(2) + self.first + entry(b"A:\\ONE", b"duplicate"),
                     header(1) + entry(b"A:\\a\0hidden", b"inconsistent padding"),
                     header(1) + res.ENTRY.pack(b"A:\\one", 0xffffffff),
                     header(1)[:15], self.prefix):
            with self.subTest(data=data), self.assertRaises(ValueError):
                res.parse_resources(data, 0)

    def test_stream_checksum_includes_prefix_and_alignment(self):
        prefix = self.prefix + header(2) + self.body
        padded = prefix + bytes(-len(prefix) % 4)
        check = -sum(v for v, in res.WORD.iter_unpack(padded)) & 0xffffffff
        raw = padded + res.WORD.pack(check)
        self.assertEqual(res.check_footer(raw, len(prefix))["zero_padding_bytes"], 3)
        for changed in (b"!" + raw[1:], raw[:-1], raw + b"\0", raw[:-7] + b"!" + raw[-6:]):
            with self.assertRaises(ValueError):
                res.check_footer(changed, len(prefix))

    def test_report_partitions_old_tail(self):
        doc = json.loads((ROOT / "analysis/res-files.json").read_text(encoding="utf-8"))
        files, info = doc["files"], doc["res"]
        self.assertEqual(info["count_at_plus_12"], len(files))
        self.assertEqual(len(files), 36)
        self.assertEqual(sum(r["rtos_strings"] == "full_path" for r in files), 30)
        pos, total = info["body_offset"], 0
        for row in files:
            self.assertEqual(row["header_offset"], pos)
            self.assertEqual(row["payload_offset"], pos + 36)
            pos += 36 + row["size"]
            total += row["size"]
        self.assertEqual((pos, total), (info["body_end"], 4839829))
        self.assertEqual(pos + 7, doc["decoded_bytes"])
        self.assertEqual(doc["legacy_tail"]["offset"], files[0]["payload_offset"])
        self.assertEqual(doc["decoded_bytes"] - files[0]["payload_offset"], 4841096)
        self.assertEqual(total + 35 * 36 + 3 + 4, doc["legacy_tail"]["bytes"])
        self.assertEqual(doc["legacy_tail"]["unassigned_bytes"], 0)
        self.assertEqual({k: v["files"] for k, v in doc["groups"].items()},
                         {"font": 12, "jpeg": 15, "wav": 5, "shell": 1, "beep": 3})
        for group, values in doc["groups"].items():
            selected = [r for r in files if r["group"] == group]
            self.assertEqual(len(selected), values["files"])
            self.assertEqual(sum(r["size"] for r in selected), values["bytes"])
        for key, n in (("original", 36), ("one_entry_control", 1)):
            replay = doc["reader_replay"][key]
            self.assertEqual(replay["matched_files"], n)
            self.assertEqual(replay["matched_bytes"], sum(r["size"] for r in files[:n]))
            self.assertEqual(int(replay["next_offset"], 16),
                             files[n-1]["payload_offset"] + files[n-1]["size"])
        self.assertEqual(doc["beep_replay"]["matched_stereo_frames"] * 2,
                         doc["groups"]["beep"]["bytes"])


if __name__ == "__main__":
    unittest.main()
