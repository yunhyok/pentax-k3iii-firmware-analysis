"""Cross Processing math and regression checks without distributing firmware."""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_processing as cp


class CrossProcessing(unittest.TestCase):
    def test_signed_interpolation_and_clamp(self):
        lut = [100, 97, 100] + [123] * 253
        self.assertEqual([cp.sample(lut, x) for x in (0, 1, 32, 64, 96, 128, 16320, 16384)],
                         [100, 100, 99, 97, 98, 100, 123, 123])

    def test_channel_order_and_luma(self):
        tables = [[v] * 256 for v in (7023, 10292, 9370)]
        self.assertEqual(cp.transform([0], tables)[3], [9204])
        self.assertEqual(cp.transform([0], tables[::-1])[3], [9644])

    def test_record(self):
        data = json.loads((ROOT / "analysis/cross-processing.json").read_text(encoding="utf-8"))
        self.assertEqual(data["rtos_sha256"], cp.fw.RTOS_SHA256)
        self.assertEqual(data["triples_by_space"], {"srgb": 27, "adobergb": 27})
        self.assertEqual(data["runs_with_different_rgb"], 48)
        self.assertEqual(data["matched_curve_values"], 58 * 1024)
        self.assertEqual(data["matched_srgb_base_values"], 31 * 1024)
        self.assertEqual([x["selected"] for x in data["negative_controls"]], [[0, 0, 0]] * 3)

