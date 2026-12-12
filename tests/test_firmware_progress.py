"""Consistency checks for the public record. Does not read or execute firmware."""
import json
import math
import struct
import unittest
from collections import Counter
from itertools import pairwise
from pathlib import Path

from tools import check_dl_decision as scene
from tools import check_firmware_progress as work

BASE = Path(__file__).resolve().parents[1] / "analysis"


class ProgressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((BASE / "firmware-progress.json").read_text(encoding="utf-8"))

    def test_input_identity(self):
        self.assertEqual(self.data["decoded_sha256"], work.SHA)
        self.assertEqual(self.data["decoded_bytes"], 78683892)
        with self.assertRaisesRegex(ValueError, "2.20"):
            work.analyze(b"incorrect version")

    def test_property_buffers_and_diagnostic_labels(self):
        props = self.data["properties"]
        self.assertEqual(props["updates"], 8)
        self.assertEqual(props["buffer_bytes"], 2 * props["half_bytes"])
        for field in props["fields"]:
            self.assertEqual(int(field["offset"], 16) + props["half_bytes"], int(field["mirror_offset"], 16))
            self.assertLessEqual(int(field["mirror_offset"], 16) + field["bytes"], props["buffer_bytes"])
        ref = json.loads((BASE / "dsp.json").read_text(encoding="utf-8"))["diagnostic_views"]["maps"]
        self.assertEqual([(m["label"], m["matching_message"]) for m in ref], [("Person", "0x64"), ("Bird", "0x65")])
        hashes = [m["packed_sha256"] for m in ref]
        self.assertEqual([props["cases"][0]["active_sha256"][k] for k in ("0x64", "0x65")], hashes)
        self.assertEqual(hashes, self.data["af"]["external_maps"]["sha256"])

    def test_af_grid_and_selection(self):
        af = self.data["af"]
        rows = af["grid_counts_by_row"]
        self.assertEqual((len(af["x"]), len(af["y"])), (19, 11))
        self.assertEqual(len(rows), 11)
        self.assertTrue(all(len(row) == 19 for row in rows))
        counts = Counter(map(int, "".join(rows)))
        self.assertEqual(sum(k*v for k, v in counts.items()), af["candidate_ids"])
        self.assertEqual(209 - counts[0], af["unique_grid_bits"])
        self.assertEqual((af["candidate_ids"], af["unique_grid_bits"]), (207, 101))
        self.assertEqual([sum(c != "0" for c in row) for row in rows], [0,13,9,13,9,13,9,13,9,13,0])
        self.assertEqual((af["x"][5], af["x"][9], af["y"][5]), (15, 28, 28))
        self.assertEqual(af["selection"]["p104_51_b100_76"], [12, 26])
        self.assertEqual(af["selection"]["p104_50_b100_76"], [10, 38])
        self.assertEqual(af["selection"]["p104_51_b100_76_disabled"], af["selection"]["empty"])
        caller = af["mode0_caller"]
        for name, pair in af["selection"].items():
            self.assertEqual(caller[name]["pair"], pair)
            self.assertEqual(caller[name]["returned"], pair[0])
        rejected = caller["p104_51_b100_76_rejected"]
        self.assertEqual(rejected["provisional"], [12, 26])
        self.assertEqual(rejected["pair"], [208, 208])
        self.assertEqual(rejected["returned"], 208)
        self.assertEqual(af["center_state"]["150"], [1, 4])
        self.assertEqual(af["center_state"]["151"], [0, 0])

    def test_candidate_handoff(self):
        result = self.data["af"]["handoff"]
        cases = result["cases"]
        self.assertEqual(len(cases), 13)
        for row in cases.values():
            self.assertEqual(row["saved"], row["pair"][0])
            self.assertEqual(row["selected_reads"], int(row["saved"] != 208))
        self.assertEqual(result["disabled_in_order"], [12, 26, 40])
        for field, ids in (("reliability", [26, 40, 208]), ("execution", [26, 40, 10])):
            self.assertEqual([cases[f"{field}_off_{n}"]["saved"] for n in (1, 2, 3)], ids)
        self.assertEqual([cases[key]["signed_value"] for key in (
            "distinct_both", "distinct_bird", "negative_both", "negative_bird", "empty"
        )], [70, 30, -70, -70, 0])

    def test_decision_boundaries(self):
        d = self.data["decision"]
        self.assertEqual(d["cases"], 818)
        for key in ("raw_counts", "key_0x62_counts"):
            self.assertEqual(len(d[key]), 10)
            self.assertEqual(sum(d[key]), d["cases"])
            self.assertTrue(all(d[key]))
        self.assertEqual(sum(d["paths"].values()), d["cases"])

        def evaluate(i, score, meta):
            scores = [0.] * 6
            scores[i] = score
            return scene.predict(scores, a=-1, b=0, c=0, d=338, meta_a=10, meta_b=meta, adjustment=0)[0]

        for i, row in enumerate(d["boundaries"]):
            t = scene.T[i]
            self.assertEqual((row["score_index"], row["threshold"]), (i, t))
            triplet = [math.nextafter(t, 0), t, math.nextafter(t, 1)]
            self.assertEqual(len({struct.pack("<f", x) for x in triplet}), 1)
            self.assertEqual([evaluate(i, x, 7 if i < 2 else 112) for x in triplet], row["below_equal_above"])
        self.assertEqual([evaluate(0, 1., m) for m in (7, 64, 112)], [5, 0, 2])
        self.assertEqual(d["controls"]["mask_0_to_15_for_raw_8"], [8]*9 + [0]*7)

    def test_auto_select(self):
        c = self.data["color"]
        self.assertEqual(c["auto_select"]["matched_setting_rows"], 40)
        self.assertEqual(c["snapshot"]["mismatch_retains_prior_scene"], 10)
        rows = c["colour"]["cases"]
        self.assertEqual([r["scene"] for r in rows], list(range(10)))
        modes = [r["mode"] for r in rows]
        self.assertEqual(self.data["decision"]["independent_lookup"]["custom_image_ids_two_variants"], [modes]*2)
        groups = {}
        for r in rows:
            key = r["custom_image"], r["hue"], r["contrast"]
            self.assertEqual(groups.setdefault(key, r["colour_sha256"]), r["colour_sha256"])
        self.assertEqual(len(groups), 5)
        self.assertEqual(len(set(groups.values())), 5)

    def test_header_and_volumes(self):
        dram = self.data["parameters"]["DRAMPARA"]
        self.assertEqual(dram["bytes"], 4 * dram["distinct_config_words_read"])
        self.assertEqual(dram["prefix_bytes"] + 2*dram["channel_bytes_each"], dram["bytes"])
        self.assertEqual(int(dram["header_offset"], 16) + dram["bytes"], dram["boot_header_bytes"])
        drive = self.data["parameters"]["FDRVPARA"]
        v = drive["volumes"]
        self.assertEqual("".join(r["drive"] for r in v), "JABEFGHR")
        for left, right in pairwise(v):
            self.assertEqual(left["start_sector"] + left["sectors"], right["start_sector"])
        self.assertEqual(v[1]["start_sector"], drive["partpara_end_sector_exclusive"])
        self.assertEqual(drive["partpara_start_sector"], 0x600)
        self.assertEqual((v[1]["start_sector"] - drive["partpara_start_sector"]) * 512,
                         drive["partpara_total_capacity_bytes"])

    def test_auxiliary_startup(self):
        p = self.data["peripherals"]
        self.assertEqual(p["decoded_sha256"], work.SHA)
        a, b = p["sric"]["startup"]
        self.assertEqual(p["sric"]["handoff"]["vector_base"], b["vector_offset"])
        self.assertEqual(sum(m["bytes"] for s in (a, b) for m in s["memory_checks"]), 34244)
        for s in (a, b):
            self.assertEqual([m["method"] for m in s["memory_checks"]], ["copy", "expand", "zero"])
        cpu = p["cpu"]
        self.assertEqual(int(cpu["address_base"], 16) + cpu["bytes"], 1 << 32)
        self.assertEqual(cpu["address_base"], cpu["reset_word"])
        self.assertEqual(cpu["vector_table_candidate"]["distinct_nonzero"], 125)


if __name__ == "__main__":
    unittest.main()
