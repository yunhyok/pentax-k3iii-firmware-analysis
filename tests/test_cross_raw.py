"""Check the public RAW development replay evidence without firmware."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_raw as raw


class RawCrossProcessing(unittest.TestCase):
    def test_property_to_slot(self):
        block = bytes(range(256)) * 40
        self.assertEqual(raw.slot_bytes(block), bytes([0x6A, *range(0x4F, 0x57), 0x5B, 0x5C,
                                                       *range(0x5E, 0x64), 0x6B, 0x6C, 0x6D]))

    def test_direct_vs_model(self):
        def load(name):
            return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))
        record = load("cross-raw.json")
        old = load("cross-presets.json")
        self.assertEqual(record["rtos_sha256"], old["rtos_sha256"])
        self.assertEqual(record["matched_preset_rgby_values"], 3072)
        self.assertEqual(record["matched_register_bytes"], 60984)
        self.assertEqual(record["shuffle_dispatch"], 1)
        self.assertEqual(record["slot_and_shot_matches_4_to_7"], [3, 1, 2, 2])
        self.assertEqual(record["changed_shot_match_7"], 1)
        self.assertTrue(record["inactive_row_ignored"])
        rows = record["presets"]
        self.assertEqual([r["index"] for r in rows], [1, 2, 3])
        self.assertEqual(len({r["register_window_sha256"] for r in rows}), 3)
        for a, b in zip(rows, old["records"], strict=True):
            self.assertEqual((a["dispatch"], a["direct_control"]), (5, b["input"]))
            self.assertEqual(a["rgby_sha256"], b["rgby_sha256"])
            self.assertEqual(a["rgb_indices"], b["rgb_indices"])
        cached, refreshed = record["series"]
        self.assertEqual(cached["codes"], [5, 5, 6, 7, 5])
        self.assertEqual(cached["codes"], refreshed["codes"])
        self.assertEqual(cached["matching_preset"], [1] * 5)
        self.assertEqual(refreshed["matching_preset"], record["input_sequence"])
        stage0, stage1 = record["liveview"]
        for live in (stage0, stage1):
            self.assertEqual(live["codes"], cached["codes"])
            self.assertEqual(live["observed_0x1b2"], [1, 0, 1, 1, 1])
        self.assertEqual(stage1["record_matches"], record["input_sequence"])
        self.assertEqual(stage0["record_matches"], [1] * 5)
        self.assertEqual((stage0["distinct_rgby"], stage1["distinct_rgby"]), (1, 3))
