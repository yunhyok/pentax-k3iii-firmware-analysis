"""Test the PRNG and the recorded K-3 III sweep without firmware."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_shuffle as shuffle


class CrossShuffle(unittest.TestCase):
    def test_retry_and_generated_fields(self):
        draws, bucket, offset, fields = shuffle.predict(0)
        self.assertEqual(draws[:3], [0, 1481765933, 1085377743])
        self.assertEqual((bucket, offset), (59, 0x38))
        self.assertEqual(fields, (4, 4, 6, 8, 5, 3, 1, 0, 2))
        self.assertEqual(shuffle.predict(1)[1:], (11, 0xB8, None))
        for n in (-1, 256):
            with self.assertRaises(ValueError):
                shuffle.predict(n)

    def test_sweep(self):
        record = json.loads((ROOT / "analysis/cross-shuffle.json").read_text(encoding="utf-8"))
        cases = [shuffle.predict(n) for n in range(256)]
        digest = sha256()
        for draws, _, _, _ in cases:
            digest.update(struct.pack(f"<{len(draws)}I", *draws))
        self.assertEqual(digest.hexdigest(), record["prng_u32le_sha256"])
        self.assertEqual(sum(len(c[0]) for c in cases), record["matched_prng_draws"])
        self.assertEqual(Counter(hex(c[2]) for c in cases), record["routes"])
        generated = [c[3] for c in cases if c[3] is not None]
        self.assertEqual(len(generated), 157)
        self.assertEqual(len(set(generated)) + 5, record["distinct_settings"])
        self.assertEqual({r[-3:] for r in generated}, set(shuffle.PERMUTATIONS))
        self.assertEqual(record["matched_rgby_values"], 262144)
        self.assertEqual(record["distinct_rgby"], 119)
        self.assertEqual(len(set(record["rgby_sha256_by_counter"])), 119)
        self.assertEqual(record["rgby_u16le_sha256"],
                         "e4cd480a5436491235bdd4177cae0976ab5a8b30d421d7942b34bacce84aa0a4")
        peer = {"decoded_sha256": "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc",
                "rgby_sha256_by_counter": record["rgby_sha256_by_counter"].copy()}
        peer["rgby_sha256_by_counter"][1] = "00" * 32
        comparison = shuffle.compare_reports(record, peer)
        self.assertEqual(comparison["matching_inputs"], [0, *range(2, 256)])
        peer["rgby_sha256_by_counter"].pop()
        with self.assertRaises(ValueError):
            shuffle.compare_reports(record, peer)
