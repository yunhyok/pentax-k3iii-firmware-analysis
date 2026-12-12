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

    def test_paf_points(self):
        af = self.data["af"]
        p = self.data["paf_points"]
        self.assertEqual((p["blocks"], p["areas"]), (af["candidate_ids"], af["unique_grid_bits"]))
        self.assertEqual(p["areas"] + p["unused_ovf_cells"], math.prod(p["ovf_shape_rows_columns"]))
        self.assertEqual(p["selectable_by_row"], [7, 0, 9, 0, 9, 0, 9, 0, 7])
        self.assertEqual(p["blocks_on_selectable_points"], 131)
        self.assertEqual(p["reduction_squared_grid_distance"], {"0": 41, "1": 56, "4": 4})
        self.assertEqual(p["center"], {"column": 8, "row": 4, "grid_bit": 104, "area": 12})
        self.assertEqual(len(p["direction_events"]), 2)
        for row in p["direction_events"]:
            self.assertEqual((row["changed"], row["unchanged"], row["reachable"]), (256, 72, 41))
        axes = self.data["paf_axes"]
        counts = axes["filters"]
        self.assertEqual(counts["all"], [415, 207, 101])
        self.assertEqual(counts["horizontalOnly"], [172, 90, 45])
        self.assertEqual(counts["verticalOnly"], [243, 117, 81])
        self.assertEqual(counts["f28Disable"], [388, 192, 101])
        self.assertEqual(counts["horizontalOnly"][2]+counts["verticalOnly"][2]-axes["both"], p["areas"])
        self.assertEqual((axes["both"], axes["horizontal_alone"], axes["vertical_alone"]), (25, 20, 56))
        self.assertEqual([v for v in axes["f28_areas"] if v < 41], [7, 12, 17])
        self.assertEqual(sum(int(n)*count for n, count in axes["search_area_multiplicity"].items()), 415)

    def test_paf_inputs(self):
        r = self.data["paf_records"]
        self.assertEqual(sum(r["execution"]["group_lengths"]), 207)
        self.assertEqual(r["execution"]["all_set_by_f3_fa"], {"10": 145, "11": 207, "00": 207})
        rel = r["reliability"]
        for k, results in rel["ok"].items():
            limit = 8 if k.startswith("strict") else 16 if k == "base" else 32
            self.assertEqual(results, [int(x <= limit) for x in rel["metric"]])
        self.assertEqual(rel["den_metric_high_ok"][2:4], [[63,16,0,1],[64,16,1,1]])
        self.assertEqual(r["type7"]["signed_by_slot"], [-71, 10, -30])
        self.assertEqual(r["recheck_diff_before_after"], [[59,-12,-41],[60,-11,-41],[61,-10,-10]])

    def test_paf_history_and_scale(self):
        from tools.check_paf_history import history, predictor

        result = self.data["af"]["history"]
        sf = result["sf_examples"]
        self.assertEqual(sum(result["sf_histogram"].values()), 207)
        self.assertEqual(sum(n for k,n in result["sf_histogram"].items() if int(k)<=125), 15)
        self.assertEqual(result["predictor_comparisons"], 207*3*7)
        self.assertEqual(result["flags_checked"], 207*len(result["cases"]))
        self.assertEqual(result["cleared_nonempty_records"], 207)
        prev_id, windows, counts = 208, {}, {}
        for key, x, keep, kind, n, mean, predicted in result["cases"]:
            self.assertEqual(keep, int(key==prev_id and key!=208))
            prev_id = key
            if key==208:
                self.assertEqual((n,mean,predicted), (0,0,0))
                windows.clear()
                counts.clear()
                continue
            window, value = history(windows.get(key, []), x, keep)
            self.assertEqual(value, mean)
            self.assertEqual(value, math.trunc(sum(window)/4))
            self.assertEqual(predictor(value, sf[str(key)], kind), predicted)
            windows[key] = window
            counts[key] = min(counts.get(key, 0)+1, 4) if keep and abs(x)<=256 else 1
            self.assertEqual(n, counts[key])
        self.assertEqual([v[-2] for v in result["cases"][:6]], [50,47,40,25,80,15])
        for x in (-50000,50000):
            self.assertEqual(predictor(x,120,3), 32767 if x>0 else -32767)

    def test_lens_context(self):
        from tools.check_scene_context import nominal

        ctx = self.data["scene_context"]
        self.assertEqual(ctx["cases"], {"producer": 284, "decision": 5})
        self.assertEqual(sum(ctx["range_counts_family3"]), 256)
        self.assertEqual([r[-1] for r in ctx["controls"]], [5,0,4,4,0])
        self.assertEqual([r[2:] for r in ctx["controls"][-2:]], [[95,0,60,65,4],[98,0,60,64,0]])
        for p, q, mm, first, second, delta, code in ctx["controls"]:
            self.assertEqual(nominal(q), mm)
            self.assertEqual(first, (p>>3)*5-50)
            adjustment = int(256*math.log2(mm))
            if delta is not None:
                self.assertEqual(delta, (second+200)//2 - (10*adjustment >> 8))
            pred, _ = scene.predict(ctx["synthetic"]["scores"], a=0, b=0, c=0, d=0,
                                    meta_a=p>>3, meta_b=p, adjustment=adjustment)
            self.assertEqual(code,pred)
        for _,_,code,before,after in ctx["special"]:
            self.assertEqual(before,nominal(code))
            self.assertNotEqual(before,after)

    def test_sric_filter(self):
        link = self.data["sric_link"]
        self.assertEqual(link["decoded_sha256"],work.SHA)
        self.assertEqual((link["temperature"]["selector"],link["temperature"]["label"]), (2,"M100"))
        self.assertTrue(link["readback_verified"])
        self.assertEqual(link["triples"],8)
        self.assertEqual(link["reuse"]["required_length"],16)
        self.assertEqual(link["reuse"]["accepted_inclusive"],[-5,5])
        self.assertEqual(link["scale_boundary"], ((1<<31)-1)//199)

    def test_paf_priority(self):
        gate = self.data["paf_axes"]["priority"]
        rank = self.data["paf_rank"]
        self.assertEqual(gate["gate_counts"], [
            [0, 208, 415, 0], [0, 12, 415, 0], [0, 26, 415, 0],
            [1, 208, 415, 27], [1, 12, 415, 27], [1, 26, 27, 0],
        ])
        self.assertEqual(gate["with_and_without_disable"],
                         len(gate["ordinary"]) * len(gate["f28"]) * len(gate["synthetic_ranks"])**2 * 2)
        self.assertEqual(gate["with_and_without_disable"], 900)
        self.assertEqual(rank["control_off_on_on_disabled"][:2], gate["control_slots_off_on"])
        self.assertEqual(rank["control_off_on_on_disabled"], [[12, 26, 208], [26, 12, 208], [12, 208, 208]])
        self.assertEqual(rank["baseline_counts"], {"1": 145, "2": 62})
        self.assertEqual(rank["id_controls"], 4 * self.data["af"]["candidate_ids"])
        self.assertEqual({pair[0] for cases in rank["cases"].values() for pair in cases}, set(range(10)) | {255})
        self.assertEqual(rank["cases"]["reliability_off"], [[4, 0], [2, 52]])
        self.assertEqual(rank["cases"]["disabled"], [[255, 0], [255, 0]])
        handoff = rank["handoff_f28_preferred"]
        self.assertEqual(handoff["accepted"], [0, [12, 26], [12, 26, 208]])
        for label in ("empty", "unreliable", "gradation", "lpf_off"):
            self.assertEqual(handoff[label], [1, [26, 208], [26, 12, 208]])

    def test_paf_cost_and_refinement(self):
        cost = self.data["paf_cost"]
        refined = self.data["paf_refine"]
        self.assertEqual(cost["minimum_tests"], 27)
        self.assertEqual(cost["matched_length_range"], [9, 24])
        self.assertEqual(cost["flat"], {"visits": 11, "proposals": 0})
        self.assertEqual([(cost[k]["shift"], cost[k]["visits"]) for k in ("same", "positive", "negative")],
                         [(0, 3), (2, 6), (-3, 9)])
        self.assertEqual(refined["position_tests"], 150)
        self.assertEqual(refined["before_cost_plus_64"], [[0, 202], [808, 0], [1000, 48], [1600, 198]])
        self.assertEqual(refined["after_cost_minus_64"], [[0, 1322], [5288, 0]])
        self.assertEqual(refined["step224_q"], [-37, 37, -73, 73])
        for name, q in (("constant_64", -64), ("alternating_64", 0)):
            a, b = cost[name], refined[name]
            self.assertEqual([a["raw_sad"], a["stored_sad"], a["reliability_input"]],
                             [b["raw"], b["trimmed"], b["refined"]])
            self.assertEqual((b["q"], b["metric"], b["ok"]), (q, a["metric"], a["ok"]))
        for name, m, ok in (("constant_64", 3, 1), ("alternating_64", 16, 1), ("alternating_65", 17, 0)):
            row = cost[name]
            self.assertEqual(row["metric"], 64 * max(row["reliability_input"][1] - 3, 0) // row["den"])
            self.assertEqual((row["metric"], row["ok"]), (m, ok))

    def test_paf_fallback_and_combination(self):
        rows = self.data["paf_fallback"]["cases"]
        self.assertEqual(len(rows), 12)
        self.assertEqual(len({(r["frame"], r["lpf12"], r["f28Only"], r["f28Disable"]) for r in rows}), 12)
        for row in rows:
            frame = row["frame"]
            self.assertEqual(row["provisional"], {2: [208, 208], 3: [12, 26], 4: [10, 38]}[frame])
            if frame == 2 or not row["lpf12"]:
                k = 2 if row["f28Disable"] else row["f28Only"]
                expected = self.data["paf_rank"]["control_off_on_on_disabled"][k]
                self.assertEqual(row["ranked"], expected)
                self.assertEqual(row["report"], [expected[0], 208])
            else:
                self.assertIsNone(row["ranked"])
                self.assertEqual(row["report"], row["provisional"])
            self.assertEqual(row["value"], {10: 20, 12: 70, 26: 30}[row["report"][0]])
        mode = self.data["paf_combine"]
        pairs = len(mode["grid"])**2 * len(mode["thresholds"])
        self.assertEqual((mode["stream_cases"], mode["stored_cases"]), (pairs, 2 * pairs))
        self.assertEqual(mode["example_output_and_store"], [[12, 12], [0, 12], [-13, 12], [12, 12]])
        self.assertEqual(mode["high_contrast"], [40, 0])

    def test_computed_af_threshold(self):
        val = self.data["paf_combine"]["computed"]
        self.assertEqual(val["index_thresholds"], [x * 11 // 16 for x in (12, 13, 15, 18, 22, 26)])
        self.assertEqual(val["combinations"], 6 * 8 * 2)
        self.assertEqual(val["boundary_pairs"], val["combinations"])
        self.assertEqual(val["values_off_on"], [[9, 12, -1], [-3, -1, -1]])

    def test_public_storage_layout(self):
        layout = self.data["storage_layout"]
        self.assertTrue(layout["contiguous"])
        self.assertEqual(layout["alignment_mib"], 1)
        self.assertEqual(
            [(r["drive"], r["start_mib"], r["size_mib"], r["end_mib"])
             for r in layout["rows"]],
            [
                ("J", 0, 840, 840),
                ("A", 840, 32, 872),
                ("B", 872, 32, 904),
                ("E", 904, 128, 1032),
                ("F", 1032, 64, 1096),
                ("G", 1096, 256, 1352),
                ("H", 1352, 328, 1680),
                ("R", 1680, 2048, 3728),
            ],
        )
        self.assertEqual(
            (layout["mapped_mib"], layout["trailing_mib_to_4gib"]),
            (3728, 368),
        )
        self.assertEqual(
            layout["partpara_prefix_sectors"]
            + layout["partpara_payload_sectors"],
            layout["partpara_end_sector"],
        )

    def test_public_sric_memory_layout(self):
        layout = self.data["sric_memory_layout"]
        self.assertTrue(layout["expand_touches_zero"])
        self.assertTrue(layout["zero_ends_at_initial_sp"])
        self.assertEqual(
            [(r["vector_offset"], r["gap_after_copy"], r["tail_bytes"],
              r["span_from_0x20000010"]) for r in layout["images"]],
            [("0x0", 29136, 13512, 47800),
             ("0x8000", 28, 13672, 15608)],
        )
        for row in layout["images"]:
            self.assertEqual(row["expand_end"], row["zero_start"])
            self.assertEqual(row["zero_end"], row["initial_sp"])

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

    def test_sric_reset_and_polling(self):
        boot = self.data["sric_handoff"]["boot"]
        a, b = self.data["peripherals"]["sric"]["startup"]
        self.assertEqual(int(boot["entry"], 16) + 1, int(a["reset_word"], 16))
        self.assertEqual(boot["second_entry_sp"], a["initial_sp"])
        self.assertEqual(boot["second_main_sp"], b["initial_sp"])
        self.assertEqual(boot["input_mask"], 8)
        n = boot["low_byte_cases_per_marker"]
        self.assertEqual(n, 256)
        self.assertEqual(boot["second_entries_zero_then_marker"],
                         [sum(not x & 8 for x in range(n)), 0])
        self.assertEqual(boot["second_entries_single_marker_bit_changed"], 32)
        self.assertEqual(boot["second_entries_single_upper_input_bit"], 24)
        self.assertTrue(boot["unready_stays_in_first_poll"])
        self.assertEqual(len({boot[k] for k in ("skip_read_marker", "state_on_switch",
                                                 "state_on_stay")}), 3)
        h = self.data["sric_handoff"]["handshake"]
        rows = self.data["sric_handoff"]["counters"]["rows"]
        self.assertEqual([t[0] for t in rows], [122, 128, 129, 130])
        self.assertEqual([t[2] for t in rows], [625, 62500, 6250, 62500])
        self.assertEqual([int(t[4], 16) - int(t[3], 16) for t in rows], [16] * 4)
        self.assertEqual([t[0] for t in rows if t[3] == h["counter_address"]], [h["counter_vector"]])
        self.assertEqual(h["first_count_switches"], [302, 102])
        self.assertEqual(h["optional_count_switch"], 301)
        self.assertTrue(h["optional_timeout_still_calls_second"])
        self.assertEqual(h["reply_cases_selector_zero"], 256)
        self.assertEqual(h["replies_writing_skip_marker"], [127])

    def test_sric_sample_history(self):
        g = self.data["sric_gyro_path"]
        self.assertEqual(g["signal"]["cases"], 256 * 2 * 2)
        self.assertEqual(g["signal"]["mask"], 7)
        self.assertEqual(g["signal"]["transition"], "rising")
        m = g["history"]
        self.assertEqual((m["initial_factor"], m["length"]), (4, 4))
        samples = m["inputs"]
        # Padded sequence computed separately from the emulator's sliding array.
        series = [[4 * x for x in samples[0]]] * 4 + samples[1:]
        expect = [[math.trunc(sum(seq) / 4) for seq in zip(*series[j:j+4])]
                  for j in range(len(samples))]
        self.assertEqual(m["responses_first_two"], expect)
        self.assertEqual(m["field_offsets"], [20, 36, 52, 56])
        self.assertEqual(m["wide_sum_result"], [2**31 - 1, -2**31])
        overlap = g["overlap"]
        self.assertEqual(overlap["entry_counter"], 1999)
        self.assertEqual(overlap["continuous_calls"], 2001)
        self.assertEqual(overlap["adjacent_controls"], [1998, 2000])
        self.assertEqual(overlap["before_restore"][:2], expect[0])
        self.assertEqual(overlap["after_restore"], [7, -9, 23])
        self.assertEqual(overlap["third_only"], [0, 0, 23, 1])
        self.assertEqual(overlap["all_zero"], overlap["before_restore"] + [0])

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
