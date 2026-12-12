"""Synthetic DSP table and published metadata checks. No firmware required."""
import json
from pathlib import Path
import unittest

from tools import check_dsp as dsp


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.base = 0x100000
        self.prefix = b"x" * 128
        self.first = dsp.ENTRY.pack(42, b"alpha", self.base + 8)
        self.second = dsp.ENTRY.pack(43, b"beta", self.base + 42)
        self.link = dsp.WORD.pack(self.base + 128)

    def parse(self, middle, link=None):
        data = self.prefix + dsp.MARKER + middle + dsp.MARKER
        return dsp.registry(data + (self.link if link is None else link), self.base, 128)

    def test_two_entries_and_unaligned_word_target(self):
        groups, rows = self.parse(self.first + self.second)
        self.assertEqual(groups[0]["entries"], 2)
        self.assertEqual(groups[0]["end_exclusive"], hex(128 + 48 * 4 + 4))
        self.assertEqual([r["name"] for r in rows], ["alpha", "beta"])
        self.assertEqual(int(rows[1]["target"], 16), self.base + 42)

    def test_wrong_backlink_missing_sentinel_and_partial_rows(self):
        for m, link in ((self.first, b""), (self.first, dsp.WORD.pack(self.base)),
                        (self.first[:-1], None), (b"", None)):
            with self.subTest(size=len(m), link=link), self.assertRaises(ValueError):
                self.parse(m, link)
        with self.assertRaises(ValueError):
            dsp.registry(self.prefix + dsp.MARKER + self.first, self.base, 128)

    def test_fields_have_independent_guards(self):
        for code, label, delta in ((42, b"beta", 4), (43, b"alpha", 4), (43, b"beta", 8),
                                   (43, b"a\0b", 4), (43, b"x"*40, 4),
                                   (43, b"beta", 3), (43, b"beta", 128)):
            with self.subTest(code=code, label=label, delta=delta), self.assertRaises(ValueError):
                self.parse(self.first + dsp.ENTRY.pack(code, label, self.base + delta))
        self.prefix = bytes(len(self.prefix))
        with self.assertRaises(ValueError):
            self.parse(self.first)

    def test_reject_other_build_before_emulation(self):
        with self.assertRaisesRegex(ValueError, "decoded.bin"):
            dsp.analyze(b"wrong build")


class PublicEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((Path(__file__).resolve().parents[1] /
                              "analysis/dsp.json").read_text(encoding="utf-8"))

    def test_layout_and_links(self):
        image = self.doc["dsp"]
        reg = self.doc["registry"]
        rows = self.doc["descriptors"]
        self.assertEqual(image["sha256"], dsp.DSP_HASH)
        self.assertEqual([c["ram_sha256"] for c in self.doc["loader"]["cases"]], [dsp.DSP_HASH]*2)
        self.assertEqual(len(reg["groups"]), 21)
        self.assertEqual(len(rows), 161)
        self.assertEqual(sum(r["name"].startswith("CEVA_CV_") for r in rows), 160)
        self.assertEqual(sum(reg["id_high16_counts_cv"].values()), 160)
        for key in ("id", "name", "target"):
            self.assertEqual(len({r[key] for r in rows}), 161)
        pos, size = 0, 0
        for table in reg["groups"]:
            self.assertEqual(table["first_index"], pos)
            start = int(table["start"], 16)
            for n in range(table["entries"]):
                self.assertEqual(int(rows[pos]["offset"], 16), start + (n+1)*48)
                pos += 1
            count = 48*(table["entries"]+2) + 4
            self.assertEqual(start + count, int(table["end_exclusive"], 16))
            size += count
        self.assertEqual((pos, size), (161, 9828))
        self.assertEqual(size, reg["table_bytes_including_markers_and_links"])
        self.assertEqual(sum(g["bytes"] for g in image["zero_runs_at_least_8192_bytes"]),
                         image["zero_run_total"])

    def test_requests(self):
        ids = {x["id"]: x["name"] for x in self.doc["descriptors"]}
        requests = self.doc["sample_requests"]
        self.assertEqual([ids[r["request_id"]] for r in requests["samples"]],
                         ["CEVA_CV_RGB2YUV", "CEVA_CV_filter2D", "user_sample_bin"])
        self.assertEqual(requests["selector_4_requests"], 0)
        ai = self.doc["deep_learning_requests"]
        self.assertEqual([len(case["transport_calls"]) for case in ai["bitmap"]], [1, 0, 0, 0])
        self.assertEqual(ai["pipe"]["transport_calls"], ["0x5302c9d8"]*2)
        tables = self.doc["data_tables"]
        self.assertEqual([tables[k]["rtos_va"] for k in ("short", "long")], ai["rtos_tables"])
        self.assertEqual(tables["short"]["identical_bytes"], 160320)
        self.assertEqual(tables["long"]["matched_elements"], 331776)

    def test_diagnostic_maps_reuse_the_postprocessor_output(self):
        views = self.doc["diagnostic_views"]
        self.assertEqual((views["gate_off_messages"], views["gate_on_messages"]), (0, 1))
        self.assertEqual(views["payload_bytes"], 2*(1 + 64*56))
        self.assertEqual(views["reused_orientation"], 1)
        hashes = self.doc["output_replay"]["synthetic_cases"][0]["message_sha256"]
        self.assertNotEqual(hashes["0x64"], hashes["0x65"])
        self.assertEqual([(m["label"], m["output_offset"], m["matching_message"],
                           m["packed_sha256"]) for m in views["maps"]],
                         [("Person", "0x88", "0x64", hashes["0x64"]),
                          ("Bird", "0x8c", "0x65", hashes["0x65"])])

    def test_outputs(self):
        outputs = self.doc["output_replay"]
        self.assertEqual(outputs["map_output"]["config_pointers"], ["0x88", "0x8c"])
        self.assertEqual(outputs["map_output"]["messages"], ["0x64", "0x65"])
        cases = outputs["synthetic_cases"]
        self.assertEqual([case["orientation"] for case in cases], [1, 6])
        self.assertEqual(sum(c["scores_matched"] for c in cases), 12)
        self.assertEqual(sum(c["map_bytes_matched"] for c in cases), 4*56*56)


if __name__ == "__main__":
    unittest.main()
