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

    def test_bootpara_header_projection(self):
        result = self.data["bootpara_header_map"]
        self.assertEqual((result["record_bytes"], result["record_words"]), (72, 18))
        self.assertEqual(result["header_bytes"], 632)
        self.assertEqual(result["constructor_probe_cases"], 18)
        self.assertEqual(result["header_projected_word_indices_zero_based"], list(range(5)))
        self.assertEqual(result["header_projected_offsets"],
                         ["0x0", "0x4", "0x8", "0xc", "0x10"])
        self.assertEqual(result["no_effect_on_constructor_word_indices_zero_based"],
                         list(range(5, 18)))
        self.assertEqual(result["tail_nonzero_word_not_projected"],
                         {"word_index": 14, "offset": "0x38", "value": "0x2"})

    def test_bootpara_m0_storage_layout(self):
        result = self.data["bootpara_m0_layout"]
        self.assertEqual(result["m0_length_store"],
                         {"pc": "0x52ff2bb4", "bootpara_offset": "0xc"})
        self.assertEqual(result["m0_payload_pointer_store"],
                         {"pc": "0x52ff2bb0", "context_offset": "0x2c"})
        self.assertEqual([row["declared_length"] for row in result["kind3_probe_cases"]],
                         [hex(x) for x in (0, 1, 511, 512, 513, 92164, 0xffffffff)])
        self.assertEqual([row["stored_length"] for row in result["kind3_probe_cases"]],
                         [hex(x) for x in (0, 1, 511, 512, 513, 92164, 0xffffffff)])
        self.assertEqual([(row["start_bytes"], row["start_lba"])
                          for row in result["start_rounding_cases"]],
                         [(0, 0), (1, 1), (511, 1), (512, 1), (513, 2), (2048, 4)])
        self.assertEqual(result["block_bytes"], 512)
        original = result["original"]
        self.assertEqual((original["m0_payload_bytes"], original["start_lba"],
                          original["payload_blocks"]), (92164, 4, 181))
        self.assertEqual((original["written_bytes"], original["padding_bytes"],
                          original["padding_value"]), (92672, 508, "0xff"))
        self.assertEqual(original["unwritten_gap_lbas_between_header_and_m0"], [2, 3])

    def test_boot_post_header_trailer_handoff(self):
        result = self.data["boot_header_trailer"]
        self.assertEqual((result["updater_header_bytes"], result["boot1_write_blocks"],
                          result["boot1_write_bytes"]), (632, 2, 1024))
        self.assertEqual((result["updater_padding_bytes"], result["updater_padding_value"]),
                         (392, "0xff"))
        copied = result["boot_copy"]
        self.assertEqual((copied["source_offset"], copied["destination"], copied["bytes"]),
                         ("0x278", "0x50b70020", 104))
        self.assertEqual((copied["word_reads"], copied["word_writes"]), (26, 26))
        self.assertEqual(result["updater_derived_handoff"]["unique_byte_values"], [255])
        self.assertTrue(result["marker_control"]["exact_copy"])
        builder = result["rtos_device_info_builder"]
        self.assertTrue(builder["source_is_post_header_trailer_not_bootpara"])
        self.assertEqual(builder["updater_derived_output_0x24"], 31)
        selector = result["boot_selector_fragment"]
        self.assertEqual(selector["header_read_offsets"], ["0x40", "0x44", "0x48"])
        self.assertEqual(selector["first_table_read_arguments"],
                         ["0x0", "0x87", "0x50b70100"])
        self.assertFalse(selector["mutating_header_0x0_through_0x3f_changes_arguments"])

    def test_boot_header_consumer_boundary(self):
        result = self.data["boot_header_usage"]
        updater = result["updater"]
        self.assertEqual(updater["bootpara_read_offsets"],
                         ["0xc", "0x10", "0x0", "0x4", "0x8"])
        self.assertEqual(updater["m0_writer_read_offsets"], ["0x10", "0xc"])
        self.assertFalse(updater["bootpara_tail_0x14_through_0x47_read"])
        self.assertFalse(updater["tail_marker_changes_header"])
        self.assertEqual(updater["unwritten_header_gap"], ["0x14", "0x40"])
        self.assertTrue(updater["allocator_poison_survives_gap"])
        m0 = result["m0"]
        self.assertEqual((m0["read_ranges"], m0["unique_bytes_read"]),
                         ([["0x40", "0x278"]], 568))
        self.assertFalse(m0["header_0x0_through_0x3f_read"])
        self.assertEqual([row["offset"] for row in m0["prefix_field_reads"]],
                         ["0x54", "0x4c", "0x50", "0x40", "0x44", "0x48"])
        boot = result["boot"]
        self.assertEqual(boot["read_ranges"],
                         [["0x40", "0x4c"], ["0x278", "0x2e0"]])
        self.assertFalse(boot["header_0x0_through_0x3f_read"])
        boundary = result["consumer_boundary"]
        self.assertTrue(boundary["boot_rom_facing_is_inference_not_observation"])
        self.assertEqual(boundary["first_word_meaning"], "unverified")

    def test_boot_resource_sequence(self):
        result = self.data["boot_resource_sequence"]
        sequence = result["cold_resource_sequence"]
        self.assertEqual([row["index"] for row in sequence], [1, 3, 10, 13, 5, 6])
        self.assertEqual([row["kind4_name"] for row in sequence],
                         ["RTOS", "SHELLCMD", None, None, "LINUX", "INITFS"])
        self.assertEqual(result["identified_kind4_indices"], [1, 3, 5, 6])
        self.assertEqual(result["partition_only_without_kind4_header_indices"], [10, 13])
        zero = result["zero_count_case"]
        self.assertEqual(zero["resource_indices"], [1, 3, 10, 13, 5, 6])
        self.assertEqual([row["blocks"] for row in zero["read_arguments"]],
                         [2, 4, 11, 14, 6, 7])
        stored = result["stored_count_case"]
        self.assertEqual([row["blocks"] for row in stored["read_arguments"]],
                         [21, 23, 30, 33, 25, 26])
        for case in result["zero_capacity_cases"]:
            self.assertNotIn(case["absent_index"], case["resource_indices"])
        self.assertTrue(all(len(case["resource_indices"]) > 6
                            for case in result["single_failure_fallback_cases"]))
        double = result["double_failure_index5"]
        self.assertEqual(double["return"], "fatal_loop")
        self.assertEqual(double["table_lbas"], ["0x100", "0x200"])

    def test_boot_adjust_identity(self):
        result = self.data["boot_adjust_identity"]
        identities = result["partition_identities"]
        self.assertEqual([row["partition_index"] for row in identities], [10, 13])
        self.assertEqual([row["name"] for row in identities],
                         ["BootAdjustWork", "ModifiableAdjustWork"])
        self.assertEqual([row["resource_slot"] for row in identities], [7, 10])
        self.assertEqual([row["adjust_local_index"] for row in identities], [0, 3])
        self.assertEqual([row["destination"] for row in identities],
                         ["0x50b82100", "0x51fa2100"])
        self.assertEqual([row["capacity"] for row in identities], [0x20000, 0x120000])
        self.assertEqual([row["ready_marker"]["value"] for row in identities],
                         ["0xa55a5aa5", "0xa55a5aa5"])
        producers = result["adjust_producers"]
        self.assertEqual([row["storage_index"] for row in producers], [10, 13])
        self.assertTrue(all(row["storage_write_captured"] for row in producers))
        self.assertTrue(all(row["checksum_sum32"] == 0 for row in producers))
        validation = result["adjust_validation"]
        self.assertEqual([row["storage_index"] for row in validation], [10, 13])
        self.assertEqual([[case["accepted"] for case in row["cases"]]
                          for row in validation],
                         [[False, False, False, False, True]] * 2)
        self.assertEqual([case["case"] for case in validation[0]["cases"]],
                         ["wrong_marker", "wrong_length", "wrong_checksum",
                          "wrong_tag_checksum_repaired",
                          "different_local_index_checksum_repaired"])
        self.assertEqual([row["index"] for row in result["boot_loads"]],
                         [1, 3, 10, 13, 5, 6])

    def test_adjust_startup_policy(self):
        result = self.data["adjust_startup_policy"]
        rows = result["rows"]
        self.assertEqual([row["storage_index"] for row in rows], [10, 11, 12, 13])
        self.assertEqual([row["name"] for row in rows],
                         ["BootAdjustWork", "CaptureAdjustWork",
                          "ImageAdjustWork", "ModifiableAdjustWork"])
        self.assertEqual([row["startup_enabled"] for row in rows],
                         [True, False, False, True])
        self.assertEqual(result["startup_route"]["events"], [
            {"operation": "measure", "local_index": 0},
            {"operation": "load_validate", "local_index": 0},
            {"operation": "measure", "local_index": 1},
            {"operation": "measure", "local_index": 2},
            {"operation": "measure", "local_index": 3},
            {"operation": "load_validate", "local_index": 3},
        ])
        gates = {case["case"]: case for case in result["load_gate_cases"]}
        self.assertEqual(gates["resource_not_ready"]["calls"], ["resource_load"])
        self.assertEqual(gates["already_resolved"]["calls"], ["resource_load"])
        self.assertEqual(gates["newly_validated"]["calls"],
                         ["resource_load", "payload_policy"])
        invalid = [case for case in result["payload_policy_cases"]
                   if not case["payload_valid"]]
        self.assertEqual([case["calls"] for case in invalid[:3]],
                         [["validate", "rebuild_and_store"]] * 3)
        self.assertEqual(invalid[3]["calls"],
                         ["validate", "salvage_records", "rebuild_and_store"])
        self.assertTrue(all(case["resolved_after"]
                            for case in result["payload_policy_cases"]))

    def test_adjust_registry_and_record_routes(self):
        result = self.data["adjust_registry"]
        self.assertEqual([(row["slots"], row["populated"], row["empty"])
                          for row in result["tables"]],
                         [(146, 95, 51), (107, 103, 4), (5, 5, 0)])
        self.assertEqual((result["registered_objects"], result["empty_slots"]),
                         (203, 55))
        self.assertTrue(result["initializer"]["isolated_stores_match_full_initialization"])
        self.assertEqual(result["initializer"]["lazy_singletons"], 203)

        rows = result["local_work_areas"]
        self.assertEqual([row["objects"] for row in rows], [168, 2, 8, 25])
        self.assertEqual([row["record_bytes"] for row in rows],
                         [123424, 1966144, 18881544, 1133544])
        startup = self.data["adjust_startup_policy"]["rows"]
        self.assertEqual([row["capacity_bytes"] for row in rows],
                         [row["bytes"] for row in startup])
        for row in rows:
            histogram = {int(size): count
                         for size, count in row["payload_size_histogram"].items()}
            self.assertEqual(sum(histogram.values()), row["objects"])
            self.assertEqual(sum(size * count for size, count in histogram.items()),
                             row["payload_bytes"])
            self.assertEqual(row["record_header_bytes"], 32 * row["objects"])
            self.assertEqual(row["record_bytes"],
                             row["payload_bytes"] + row["record_header_bytes"])
            self.assertEqual(row["capacity_remaining_after_records"],
                             row["capacity_bytes"] - row["record_bytes"])

        header = result["record_header"]
        self.assertEqual(header["bytes"], 32)
        self.assertEqual((header["headers_replayed"], header["unique_nonempty_tags"],
                          header["manager_walker_records"]), (203, 203, 203))
        self.assertTrue(header["manager_walker_boundary_match"])
        parser = result["record_parser"]
        self.assertEqual(parser["special_identifier_range"], ["0x82", "0x91"])
        self.assertEqual((parser["special_records_skipped_before_gate"],
                          parser["ordinary_records"]), (16, 187))
        special = parser["special_records"]
        self.assertEqual((special["table"], special["local_index"],
                          special["record_type"], special["payload_bytes_each"]),
                         (0, 3, "0x23", 16))
        self.assertTrue(special["slots_equal_identifiers"])
        cases = {row["case"]: row["installed_records"] for row in parser["cases"]}
        self.assertEqual(cases, {"flag_zero": 187, "status_magic": 187,
                                 "payload_magic": 187, "neither_magic": 0})

        consumers = result["special_record_consumers"]
        self.assertEqual((consumers["local_index"], consumers["objects_dispatched"],
                          consumers["special_objects_dispatched"]), (3, 25, 16))
        self.assertEqual((consumers["backup_collector_callsite"],
                          consumers["collection_dispatcher"],
                          consumers["vtable_slot"],
                          consumers["special_load_method"]),
                         ("0x52eacf4c", "0x52eabdc4", "+0x38", "0x52eb776c"))
        self.assertEqual((consumers["unique_primary_keys"],
                          consumers["zero_backup_keys"],
                          consumers["modeled_nonzero_backing_destinations"]), (16, 16, 16))
        self.assertEqual([(row["available_bytes"], row["copy_bytes"], row["return"])
                          for row in consumers["boundary_cases"]],
                         [(0, 0, False), (16, 16, True), (32, 16, True)])

        census = result["special_reference_census"]
        self.assertEqual((census["special_objects"],
                          census["object_address_constructions"],
                          census["constructions_per_object"]), (16, 32, 2))
        self.assertEqual(census["aligned_object_pointer_words"], 0)
        self.assertEqual((census["primary_key_pointer_words"],
                          census["primary_key_pointer_words_per_key"],
                          census["primary_key_immediate_constructions"],
                          census["primary_key_literal_bytes_each"],
                          census["nul_terminated_key_literal_occurrences_per_key"]),
                         (16, 1, 0, 15, 1))
        self.assertEqual(census["direct_dispatcher_branches"], ["0x52eacf4c"])
        self.assertEqual(census["direct_leaf_branches"], [])
        self.assertEqual(census["leaf_pointer_words"], 16)
        self.assertEqual([(row["role"], row["count"], row["first"], row["last"])
                          for row in census["construction_regions"]],
                         [("registry table stores", 16, "0x52eaf7f0", "0x52eaf940"),
                          ("lazy constructor tail", 16, "0x52eb1444", "0x52eb1754")])

        salvage = result["invalid_payload_salvage"]
        self.assertEqual((salvage["local_index"], salvage["records_scanned"],
                          salvage["backup_key_objects"], salvage["records_installed"],
                          salvage["special_records_installed"]), (3, 25, 3, 3, 0))
        self.assertEqual(salvage["backup_key_identifiers"],
                         ["0x14", "0x65", "0x69"])
        self.assertEqual(salvage["header_status_required"], "0xa55a5aa5")

    def test_drampara_channel_register_map(self):
        mapping = self.data["drampara_channel_map"]
        rows = mapping["rows"]
        self.assertEqual(mapping["words_per_channel"], 68)
        self.assertEqual(mapping["different_words"], 13)
        self.assertEqual(mapping["different_word_indices_zero_based"],
                         [12, 13, 14, 15, 16, 18, 19, 20, 29, 30, 31, 32, 67])
        self.assertEqual(mapping["actual_swap_cases"], 2 * len(rows))
        self.assertEqual(mapping["synthetic_marker_cases"], 2 * len(rows))
        self.assertEqual(mapping["all_word_marker_cases"],
                         2 * mapping["mapped_words_per_channel"])
        self.assertEqual(mapping["mapped_words_per_channel"], 68)
        self.assertEqual(len(mapping["all_word_register_offsets"]), 68)
        self.assertEqual(len(mapping["all_word_writer_pcs"]), 68)
        self.assertEqual(sum(map(len, mapping["all_word_register_offsets"])),
                         mapping["mapped_register_stores_per_channel"])
        self.assertEqual(list(map(len, mapping["all_word_register_offsets"])), [1] * 67 + [9])
        self.assertEqual(list(map(len, mapping["all_word_writer_pcs"])), [1] * 67 + [9])
        self.assertEqual(sum(row["stores_per_channel"] for row in rows),
                         mapping["changed_register_stores_per_channel"])
        self.assertTrue(all(a != b for row in rows for a, b in [row["values"]]))
        for row in rows:
            a, b = map(lambda x: int(x, 16), row["payload_offsets"])
            self.assertEqual(b - a, 272)
            self.assertEqual(len(row["register_offsets"]), row["stores_per_channel"])
            self.assertEqual(len(row["writer_pcs"]), row["stores_per_channel"])
        repeated = rows[-1]
        self.assertEqual(repeated["word_index"], 67)
        self.assertEqual(list(map(lambda x: int(x, 16), repeated["register_offsets"])),
                         list(range(0x354, 0x378, 4)))
        self.assertTrue(all(row["stores_per_channel"] == 1 for row in rows[:-1]))

    def test_drampara_retry_replacements(self):
        retry = self.data["drampara_retry"]
        self.assertEqual(retry["source_word_indices_zero_based"], [29, 30, 31, 32])
        self.assertEqual(retry["register_offsets"],
                         ["0x100e4", "0x100e8", "0x100ec", "0x100f0"])
        self.assertEqual(retry["non_three_mode_controls"], [0, 1, 2, 4])
        self.assertEqual(retry["original_code_cases"], 26)
        self.assertEqual(retry["static_literal_loads"], 26)
        self.assertEqual(len(retry["static_literal_unique_values"]), 23)
        source = retry["retry_mode_source"]
        self.assertEqual(source["source_register"], "0x4dff4000")
        self.assertEqual(source["retry_mode_source_bits"], "31:28")
        self.assertEqual(source["retry_mode_destination"], "0x3fff7454")
        self.assertEqual(source["low_six_bits_destination"], "0x3fff7100")
        for row in source["cases"]:
            value = int(row["input"], 16)
            self.assertEqual(row["retry_mode"], value >> 28)
            self.assertEqual(row["low_six_bits"], value & 0x3f)
        self.assertTrue(retry["third_result_discarded"])
        self.assertEqual(retry["first_retry_success_return"], "0x0")
        self.assertEqual(retry["third_call_success_return"], "0xffffffff")
        self.assertEqual(retry["third_call_failure_return"], "0xffffffff")
        mapping = {row["word_index"]: row
                   for row in self.data["drampara_channel_map"]["rows"]}
        for channel in retry["channels"]:
            self.assertEqual(channel["original_words_29_to_32"],
                             [mapping[i]["values"][channel["channel"]] for i in range(29, 33)])
            self.assertNotEqual(channel["mode_not_3"], channel["mode_3"])
            for mode in ("mode_not_3", "mode_3"):
                self.assertEqual(len(channel[mode]["first_retry"]), 4)
                self.assertEqual(len(channel[mode]["second_retry"]), 4)
                self.assertNotEqual(channel[mode]["first_retry"],
                                    channel[mode]["second_retry"])

    def test_drampara_phase_protocol(self):
        result = self.data["drampara_phase_protocol"]
        self.assertEqual(result["register_offset"], "0x8c08")
        self.assertEqual(result["stage_field_bits"], "6:4")
        self.assertEqual((result["request_bit"], result["error_bit"]), (0, 8))
        self.assertEqual(result["commands"], [hex((stage << 4) | 1) for stage in range(5)])
        self.assertEqual(result["success_statuses"], [hex(stage << 4) for stage in range(5)])
        self.assertEqual(result["error_statuses"],
                         [hex((stage << 4) | 0x100) for stage in range(5)])
        self.assertEqual(result["completed_cases"], 21)
        self.assertEqual(result["direct_success"], {"return_value": "0x0", "status_reads": 5})
        for key, reads in (("stable_error_each_phase", 6),
                           ("transient_nonterminal_each_phase", 9),
                           ("error_on_first_sample_only", 7),
                           ("error_on_second_sample", 6)):
            self.assertEqual([row["phase"] for row in result[key]], list(range(5)))
            self.assertEqual([row["status_reads"] for row in result[key]], [reads] * 5)
        self.assertFalse(result["persistent_command_echo"]["completed"])
        self.assertGreater(result["persistent_command_echo"]["status_reads_before_bound"], 100)

    def test_paf_signal_layout(self):
        d = self.data["paf_dispatch"]
        self.assertEqual(sorted(d["full_windows_in_address_order"]), list(range(180, 197)))
        self.assertEqual(d["full_windows_in_address_order"][-4:], [195, 196, 193, 194])
        lengths = {int(k): n for k, n in d["length_histogram"].items()}
        self.assertEqual(sum(lengths.values()), self.data["paf_points"]["blocks"])
        self.assertEqual(2 * sum(n * lengths[n] for n in (96, 44, 70)), d["samples_per_set"])
        self.assertEqual((d["samples_per_set"], d["sets_tested"]), (2484, 2))
        filters = self.data["paf_axes"]["filters"]
        ordinary = filters["horizontal_without_f28"][1]
        fast = filters["horizontalOnly"][1] - ordinary
        vertical = filters["verticalOnly"][1]
        self.assertEqual(d["candidates_by_pair_spacing"], {"96": ordinary, "44": fast, "70": vertical})
        self.assertEqual(d["request_to_passes"], {"0": [0], "1": [1], "2": [0, 1],
                                                  "3": [3], "7": [0, 1]})
        self.assertEqual(d["service_calls"], 5 * len(d["test_ids"]))
        self.assertEqual(d["output_samples_compared"], 5440)
        self.assertEqual(d["retry_id_return"], [[12, 1], [135, 0]])

    def test_paf_conversion(self):
        p = self.data["paf_conversion"]
        rows = p["spike_sad_fraction_ssd_center_position_correction_slot2"]
        self.assertEqual(rows[1], [320, -76, 0, -84, 0, -84])
        for _, _, _, position, correction, out in rows:
            self.assertEqual(position + correction, out)
        self.assertEqual([r[2] for r in rows[-2:]], [0, -1])
        self.assertEqual(p["slot2_types_0_3"], [[-59, -64, -75], [-26, -32, -43]])
        edge = p["spike_allowance_metric_sad_flag_slot2"]
        self.assertEqual(edge[:2], [[4728, 750, 30, 0, -379], [4729, 750, 30, 1, -76]])
        for _, allowance, value, flag, result in edge[2:]:
            self.assertEqual(value, 64 * (4956 - allowance) // 8640)
            self.assertEqual(flag, 1)
            self.assertEqual(result, None if value > 32 else -76)
        self.assertEqual(p["slot2_readbacks"], p["cases"] - sum(r[-1] is None for r in edge))

    def test_paf_temperature_terms(self):
        t = self.data["paf_temperature"]
        self.assertEqual(t["counts"], {"horizontal": 75, "F2.8": 15, "vertical": 117})
        self.assertEqual(t["distinct_rows"], 11)
        base = sum(t["counts"].values()) * len(t["masks"])
        extra = t["distinct_rows"] * (2**len(t["mask_order"]) - len(t["masks"]))
        self.assertEqual(t["cases"], (base + extra) * len(t["operations"]) * len(t["inputs"]))
        ranges = {(g, mask): values for g, mask, *values in t["type3_ranges"]}
        self.assertEqual(len(ranges), 12)
        for group in t["counts"]:
            self.assertEqual(ranges[group, 17], [0] * 4)
        self.assertEqual(ranges["F2.8", 0][2:], [-21, -20])
        self.assertEqual(ranges["F2.8", 1][2:], [5, 5])

    def test_paf_retry_decisions(self):
        r = self.data["paf_retry"]
        ids = r["ranked_ids"]
        self.assertEqual(len(r["retries"]), 9)
        for count, failed, chosen, updated in r["retries"]:
            self.assertEqual(chosen, ids[failed] if failed < count else ids[0])
            self.assertEqual(updated, failed < count)
        self.assertEqual(r["second_check_edge"], [134, 135])
        self.assertEqual(r["request_gate_cases"], 4 * 4 * 5)
        self.assertEqual(r["pair_cases"], 4 * 4 * 5 * 3)
        self.assertEqual(r["ratio_cases"], 208)
        self.assertIn([30, 49, 0, 0], r["ratio_examples"])
        self.assertIn([31, 113, 3, 31], r["ratio_examples"])

    def test_paf_slot_replacement(self):
        s = self.data["paf_service"]
        d = self.data["paf_dispatch"]
        self.assertEqual(s["entry"], self.data["paf_retry"]["checks"][0])
        self.assertEqual(s["path"][:3], [d[key] for key in ("dispatch", "processing", "consumer")])
        rows = s["candidates"]
        self.assertEqual({str(r["length_per_input"]) for r in rows}, set(d["length_histogram"]))
        self.assertEqual(s["temperature_inputs"], self.data["paf_conversion"]["temperature_inputs"])
        self.assertEqual(s["replacements"], 4 * len(rows) * len(s["temperature_inputs"]))
        self.assertEqual(s["flat_controls"], s["replacements"])
        for r in rows:
            self.assertEqual(r["return_code"], int(r["candidate"] < 135))
            self.assertEqual([x[0] for x in r["bias_and_slot2"]], [-10, 0, 10, 25])
            a, b, c, d25 = [x[2] for x in r["bias_and_slot2"]]
            self.assertEqual((a, b), (-c, 0))
            self.assertLess(d25, c)
        readings = {r["candidate"]: r["bias_and_slot2"][2] for r in rows}
        self.assertEqual(readings[12], [10, -50, -32, -19])
        self.assertEqual(readings[26], [10, -19, -12, -11])
        self.assertEqual(readings[28], [10, -39, -32, -24])

    def test_paf_inverse_from_public_measurements(self):
        # Search only scales observed in the previous independent bank run.
        # Do not assume that rounded outputs identify a unique calibration.
        history = self.data["af"]["history"]
        scales = [int(key) for key in history["sf_histogram"]]
        ranges = self.data["paf_temperature"]["type3_ranges"]
        count = {}
        for row in self.data["paf_service"]["candidates"]:
            candidate = row["candidate"]
            lo, hi, lo2, hi2 = next(r[2:] for r in ranges if r[:2] == [row["group"], 1])
            fits = []
            for sf in scales:
                for low in range(lo, hi + 1):
                    for high in range(lo2, hi2 + 1):
                        results = []
                        for bias, *_ in row["bias_and_slot2"]:
                            position = math.trunc(-512 * bias / 100)
                            raw = [(position + delta) * sf for delta in (low, 0, high)]
                            results.append([bias] + [(1 if y >= 0 else -1) * ((abs(y) + 256) // 512)
                                                     for y in raw])
                        if results == row["bias_and_slot2"]:
                            fits.append((sf, low, high))
            count[candidate] = len(fits)
            if str(candidate) in history["sf_examples"]:
                self.assertEqual([fit[0] for fit in fits], [history["sf_examples"][str(candidate)]])
        self.assertEqual(count, {0: 1, 12: 1, 26: 1, 28: 1, 135: 2, 153: 2, 180: 1, 185: 4, 188: 2})

    def test_paf_three_settings(self):
        from itertools import combinations

        from tools import check_paf_inverse as inv

        result = self.data["paf_inverse"]
        readings = result["slot2_by_candidate"]
        self.assertEqual(inv.analyze(self.data, readings), result)
        self.assertEqual(result["joint_possibilities_before"], 32)
        self.assertEqual(result["minimum_settings"], 3)
        self.assertEqual(result["grid_size"], 51 * 3)
        self.assertEqual(result["separating_triples"], 12)
        self.assertEqual(result["unique_after"], 9)
        self.assertEqual(readings[2], [185, 19, 19, -24])
        # Check injectivity of the selected experiment and remove each
        # setting in turn. This does not depend on the bitset search.
        fits = inv.candidates(self.data)
        for n in (2, 3):
            for settings in combinations(result["settings"], n):
                sizes = [len({tuple(inv.predict(p, *x) for x in settings) for p in group})
                         for group in fits.values()]
                self.assertEqual(sizes == list(map(len, fits.values())), n == 3)
        changed = [row[:] for row in readings]
        changed[0][1] += 3
        with self.assertRaisesRegex(ValueError, "rounded reading"):
            inv.analyze(self.data, changed)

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

    def test_sric_third_field_scope(self):
        third = self.data["sric_third_field"]
        self.assertEqual(third["startup_words"], [0, 0, 0])
        self.assertEqual(len(third["direct_base_literal_offsets"]), 4)
        producer = third["mean_producer"]
        self.assertEqual(producer["result"], [34, -40, 0])
        self.assertEqual([(e["offset"], e["bytes"]) for e in producer["write_events"]],
                         [(0, 4), (4, 4)])
        apply = third["staged_apply"]
        self.assertEqual(apply["nonzero_write_offsets"], [0, 4])
        self.assertEqual(apply["third_preserved_cases"], len(apply["cases"]))
        for row in apply["cases"]:
            self.assertEqual(row["result"][2], row["initial"][2])
            if any(row["pending"]):
                self.assertEqual(row["result"][:2], row["pending"][:2])
            else:
                self.assertEqual(row["result"], row["initial"])
        self.assertEqual(third["status_snapshot"]["read_offsets"], [0, 4])
        self.assertEqual(third["response_0x42"]["read_offsets"], [0, 4, 8])
        direct = third["direct_reference_census"]
        self.assertEqual(direct["literal_words_by_target_offset"], [4, 0, 0])
        self.assertEqual(direct["literal_load_xrefs"], 29)
        self.assertEqual(direct["xrefs_by_literal_word"], [12, 11, 4, 2])
        self.assertEqual(direct["executed_xrefs"], direct["literal_load_xrefs"])
        self.assertEqual(direct["executed_paths"], 7)
        self.assertEqual((direct["active_read_events"], direct["active_write_events"]),
                         (46, 8))
        self.assertEqual(direct["read_offsets"], [0, 4, 8])
        self.assertEqual(direct["write_offsets"], [0, 4])
        self.assertEqual(direct["third_word_write_events"], 0)
        self.assertEqual(direct["thumb_movw_movt_target_constructions"], 0)
        self.assertEqual(direct["initialized_ram_target_pointer_words"], 0)
        commands = third["command_dispatch_audit"]
        self.assertEqual(commands["registered_handlers"], 40)
        self.assertEqual(commands["payload_patterns"], 3)
        self.assertEqual(commands["executed_cases"], 120)
        self.assertEqual(commands["returned_cases_by_pattern"], [38, 38, 37])
        self.assertEqual(commands["bounded_cases_by_pattern"], [2, 2, 3])
        self.assertEqual(commands["unique_bounded_handlers"], 3)
        self.assertEqual(commands["instruction_bound_per_case"], 5000)
        self.assertEqual(commands["active_record_write_events"], 0)
        self.assertEqual(commands["third_word_write_events"], 0)
        self.assertTrue(commands["synthetic_unmapped_pages_created_on_demand"])
        continuation = commands["bounded_continuations"]
        self.assertEqual(continuation["executed_cases"], 5)
        self.assertTrue(continuation["peripheral_ready"]["returned"])
        self.assertEqual(continuation["peripheral_ready"]["modeled_status_bit"], 0)
        self.assertEqual(continuation["peripheral_ready"]["instructions"], 14402)
        self.assertEqual(continuation["asynchronous_completion"]["non_busy_states"],
                         [0, 1, 2])
        self.assertEqual(continuation["asynchronous_completion"]["returned_cases"], 3)
        self.assertEqual(continuation["asynchronous_completion"]["instructions_by_state"],
                         [917, 917, 917])
        memory = continuation["extended_memory_test"]
        self.assertEqual(memory["bytes"], 16384)
        self.assertEqual(memory["patterns"], 4)
        self.assertTrue(memory["returned"])
        self.assertEqual(memory["instructions"], 655978)
        self.assertTrue(memory["final_pattern_verified_across_full_region"])
        self.assertEqual(continuation["active_record_write_events"], 0)
        self.assertEqual(continuation["third_word_write_events"], 0)
        vectors = third["vector_handler_census"]
        self.assertEqual(vectors["vector_table_words"], 256)
        self.assertEqual(vectors["valid_vector_entries"], 151)
        self.assertEqual(vectors["reserved_or_nonhandler_entries"], 104)
        self.assertEqual(vectors["unique_handlers"], 37)
        self.assertEqual(vectors["zero_state_returned_handlers"], 24)
        self.assertEqual(vectors["zero_state_bounded_handlers"], 13)
        self.assertEqual(vectors["instruction_bound_per_handler"], 10000)
        self.assertEqual(vectors["zero_state_active_write_events"], 0)
        self.assertEqual(vectors["positive_control_write_offsets"], [0, 4])
        self.assertTrue(vectors["positive_control_third_word_preserved"])
        stress = vectors["nonzero_state_sweep"]
        self.assertEqual(stress["byte_patterns"], [1, 85, 170, 255])
        self.assertEqual(stress["handlers_per_pattern"], vectors["unique_handlers"])
        self.assertEqual(stress["executed_cases"], 148)
        self.assertEqual(stress["instruction_bound_per_handler"], 10000)
        self.assertEqual(stress["protected_pointer_words"], 520)
        self.assertEqual(stress["modified_zero_bytes_per_case"], 62104)
        self.assertTrue(all((row["returned_handlers"], row["bounded_handlers"])
                            == (23, 14) for row in stress["cases"]))
        self.assertEqual(stress["active_record_write_events"], 0)
        self.assertEqual(stress["third_word_write_events"], 0)
        bounded = vectors["bounded_handler_classification"]
        self.assertEqual(bounded["reset_handoff_handlers"], 1)
        self.assertEqual(bounded["reset_vector_entries"], 1)
        self.assertEqual(bounded["reset_modeled_ready_words"], 1)
        self.assertTrue(bounded["reset_reached_runtime_entry"])
        self.assertEqual(bounded["direct_self_loop_handlers"], 10)
        self.assertEqual(bounded["direct_self_loop_vector_entries"], 124)
        self.assertEqual(bounded["service_loop_handlers"], 2)
        self.assertEqual(bounded["service_loop_vector_entries"], 2)
        self.assertEqual(bounded["service_helper_calls_per_10000_instructions"],
                         [909, 909])
        self.assertEqual(bounded["active_record_write_events"], 0)
        self.assertTrue(bounded["all_bounded_handlers_classified"])
        restart = third["reset_reinitialization_probe"]
        self.assertEqual(restart["executed_cases"], 3)
        self.assertTrue(all(row["result"] == [0, 0, 0] for row in restart["cases"]))
        self.assertTrue(all(any(row["initial"]) for row in restart["cases"]))
        self.assertEqual(restart["write_offsets"], [0, 4, 8])
        self.assertEqual(restart["write_bytes_each"], 4)
        self.assertTrue(restart["single_zero_fill_instruction"])
        self.assertTrue(restart["reset_handoff_reaches_second_image_initialization"])
        self.assertFalse(restart["active_words_preserved_across_reset"])

    def test_drive_path_namespace_aggregates(self):
        paths = self.data["drive_path_namespace"]
        order = paths["drives_in_fdrvpara_order"]
        self.assertEqual(order, [row["drive"] for row in self.data["parameters"]["FDRVPARA"]["volumes"]])
        self.assertEqual(paths["drive_letters_not_in_fdrvpara"], ["C", "I", "W"])
        report_order = order + paths["drive_letters_not_in_fdrvpara"]
        self.assertEqual(sorted(drive for drive in report_order
                                if paths["by_drive"][drive]["path_literals"]),
                         paths["observed_drive_letters"])
        self.assertEqual(sum(paths["by_drive"][drive]["path_literals"] for drive in report_order),
                         paths["path_literals"])
        for drive in report_order:
            row = paths["by_drive"][drive]
            self.assertEqual(row["root"] + row["nested"], row["path_literals"])
            self.assertEqual(sum(row["extensions"].values()), row["path_literals"])

        aligned = paths["aligned_pointer_words"]
        immediate = paths["movw_movt"]
        union = paths["direct_reference_union"]
        self.assertEqual(sum(aligned["location_group_sizes"]), aligned["references"])
        self.assertEqual(aligned["references"], aligned["unique_paths"])
        self.assertEqual(sum(aligned["by_drive"].values()), aligned["unique_paths"])
        self.assertEqual(sum(immediate["by_drive_references"].values()), immediate["references"])
        self.assertEqual(sum(immediate["by_drive_unique_paths"].values()), immediate["unique_paths"])
        self.assertEqual(sum(union["by_drive"].values()), union["unique_paths"])
        self.assertEqual(union["unique_paths"],
                         aligned["unique_paths"] + immediate["unique_paths"])
        self.assertEqual(union["unique_paths"] + union["not_in_two_censuses"],
                         paths["path_literals"])
        probe = paths["paired_reader_probe"]
        self.assertEqual(probe["matched_casefolded_suffix_pairs"], 12)
        self.assertEqual(probe["executed_cases"], probe["successful_returns"])
        self.assertEqual(probe["open_uses_first_path_argument"], probe["executed_cases"])
        self.assertEqual(probe["second_path_argument_not_forwarded_to_open"],
                         probe["executed_cases"])
        self.assertEqual(probe["service_sequence"], ["open", "read", "close"])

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
        vectors = cpu["vector_table_candidate"]
        self.assertEqual(vectors["zero_entries"] + vectors["distinct_nonzero"],
                         vectors["entries"])
        self.assertEqual(vectors["immediate_rte"] + vectors["nontrivial"],
                         vectors["distinct_nonzero"])
        wrappers = vectors["standard_call_wrappers"]
        self.assertEqual([row["vector"] for row in wrappers],
                         [28, 29, 30, 31, 90, 92, 93, 186, 187, 188, 189,
                          218, 219, 220, 221, 222, 224, 225])
        self.assertEqual([row["source"] for row in wrappers],
                         ["CMT0 CMI0", "CMT1 CMI1", "CMT2 CMI2", "CMT3 CMI3",
                          "USB0 USBR0", "RTC ALM", "RTC PRD", "SCI2 ERI2",
                          "SCI2 RXI2", "SCI2 TXI2", "SCI2 TEI2", "SCI1 ERI1",
                          "SCI1 RXI1", "SCI1 TXI1", "SCI1 TEI1", "SCI5 ERI5",
                          "SCI5 TXI5", "SCI5 TEI5"])
        self.assertEqual([row["call_target_offset"] for row in wrappers],
                         ["0x8287", "0x12fc9", "0x8683", "0x8693", "0xffee",
                          "0x887d", "0x892e", "0x7427", "0x7417", "0x73ba",
                          "0x73d5", "0x70dc", "0x7038", "0x6fe2", "0x6ffd",
                          "0x7734", "0x76d7", "0x76f2"])
        irq = vectors["external_irq0_to_irq7"]
        self.assertEqual(sorted(irq["nontrivial"] + irq["immediate_rte"]),
                         list(range(64, 72)))
        self.assertEqual(irq["immediate_rte"], [68])
        gates = irq["gate_flow"]
        self.assertEqual(gates["vectors"], [64, 65, 66, 67, 69, 70, 71])
        self.assertEqual(gates["vectors"], gates["entry_clear_vectors"])
        self.assertEqual(gates["static_reenable_vectors"], [67, 69])
        self.assertEqual(gates["conditional_request_clear_vectors"], [71])
        self.assertEqual(gates["request_registers"],
                         ["IR064", "IR065", "IR066", "IR067", "IR069", "IR070", "IR071"])
        self.assertEqual(gates["enable_bits"], [0, 1, 2, 3, 5, 6, 7])
        shared = irq["shared_mask_route"]
        self.assertEqual((shared["window_bytes"], shared["word_scan_count"]), (56, 14))
        self.assertTrue(shared["argument_is_byte_displacement"])
        self.assertEqual(shared["vector_possible_arguments"], {
            "64": [0], "65": [6], "66": [7], "67": [1, 3, 5, 12],
            "69": [10], "70": [], "71": [],
        })
        self.assertEqual(shared["selective_clear_arguments"], [8, 10, 11])
        self.assertEqual(shared["selective_clear_word_offsets"], [32, 40, 44])
        self.assertEqual(shared["synthetic_prefill_cases"], 14)
        complex_vectors = vectors["complex_vectors"]
        self.assertEqual([(row["vector"], row["source"]) for row in complex_vectors],
                         [(0, "BRK"), (64, "IRQ0"), (65, "IRQ1"), (66, "IRQ2"),
                          (67, "IRQ3"), (69, "IRQ5"), (70, "IRQ6"), (71, "IRQ7"),
                          (246, "RIIC0 EEI0"), (247, "RIIC0 RXI0"),
                          (248, "RIIC0 TXI0"), (249, "RIIC0 TEI0")])
        riic = vectors["riic0_flows"]
        self.assertEqual([(row["vector"], row["confirmed_data_flow"]) for row in riic],
                         [(248, "writes ICDRT"), (249, "reads ICDRR"),
                          (247, "reads ICDRR"), (246, "status/event dispatch")])
        self.assertEqual(list(riic[0]["direct_register_references"]),
                         ["ICCR2", "TMOCNTL (16-bit access)", "ICDRT"])
        self.assertEqual(vectors["riic0_eei_enable_status_pairs"], [
            {"bit": 1, "enable": "ALIE", "status": "AL"},
            {"bit": 0, "enable": "TMOIE", "status": "TMOF"},
            {"bit": 4, "enable": "NAKIE", "status": "NACKF"},
        ])
        callbacks = vectors["riic0_callbacks"]
        self.assertEqual(callbacks["setter_slots"],
                         ["0x14e8", "0x14ec", "0x14f0", "0x14f4",
                          "0x14f8", "0x14fc", "0x1500"])
        self.assertEqual([(row["predicate"], row["slot"], row["operation_codes"])
                          for row in callbacks["event_routes"]], [
            ("ALIE & AL", "0x14f8", None),
            ("TMOIE & TMOF", "0x14fc", None),
            ("NAKIE & NACKF", "0x1500", [12, 13]),
        ])
        self.assertEqual([(row["operation_code"], row["callback_state"], row["slot"])
                          for row in callbacks["completion_routes"]], [
            (22, 20, "0x14ec"), (23, 19, "0x14e8"),
            (13, 7, "0x14f0"), (12, 11, "0x14ec"),
        ])
        self.assertEqual(callbacks["direct_slot_load_counts"]["0x14f4"], 0)
        self.assertEqual(sum(callbacks["direct_slot_load_counts"].values()), 7)
        self.assertEqual(len(callbacks["setter_direct_reference_census"]), 7)
        for row in callbacks["setter_direct_reference_census"].values():
            self.assertEqual(row, {"exact_32bit_pointer_literals": 0,
                                   "bsr_a_or_bsr_w_shaped_calls": 0})
        cmt = vectors["cmt_flows"]
        self.assertEqual(cmt["registers"], {
            "0x88000": "CMSTR0", "0x88002": "CMT0.CMCR",
            "0x88004": "CMT0.CMCNT", "0x88006": "CMT0.CMCOR",
        })
        setup = cmt["cmt0_setup"]
        self.assertEqual((setup["source_clock_hz_constant"], setup["clock_divisor"],
                          setup["target_interrupt_hz"], setup["cmcor"]),
                         (32000000, 8, 1000, 3999))
        self.assertEqual((setup["request_register"], setup["enable_register"],
                          setup["enable_bit"]), ("IR028", "IER03", 4))
        service = cmt["cmt0_service"]
        self.assertEqual((service["counter_bits"], service["counter_increment"],
                          service["rom_delta"], service["independent_accumulators"],
                          service["synthetic_wrap_cases"]), (64, 1, 65537, 2, 4))
        self.assertEqual([(row["channel"], row["vector"], row["slot"])
                          for row in cmt["callback_dispatch"]],
                         [(2, 30, "0x1518"), (3, 31, "0x151c")])
        self.assertTrue(all(row["null_checked"] for row in cmt["callback_dispatch"]))
        registration = cmt["callback_registration"]
        self.assertEqual((registration["configuration_entry"],
                          registration["direct_configuration_calls_or_tailcalls"],
                          registration["setter_offset"],
                          registration["direct_setter_calls"]),
                         ("0xc9b3", 13, "0x8657", 1))
        self.assertEqual(registration["descriptor_registers"], {
            "CMSTR1": "0x88010", "CMCR": "0x88012",
            "CMCNT": "0x88014", "CMCOR": "0x88016",
        })
        self.assertEqual((registration["descriptor_channel"],
                          registration["cmt2_clock_divisor"],
                          registration["interrupt_priority"]), (2, 32, 13))
        self.assertEqual(len(registration["configuration_call_sites"]), 13)
        self.assertFalse(registration["cmt3_direct_callback_registration_found"])
        self.assertFalse(registration["indirect_callback_registration_excluded"])
        self.assertEqual([(row["channel"], row["descriptor_offset"])
                          for row in cmt["descriptor_table"]],
                         [(0, "0x210"), (1, "0x240"),
                          (2, "0x270"), (3, "0x2a0")])
        sources = cmt["cmt2_callback_sources"]
        self.assertEqual([(row["selector"], row["command_code"],
                           row["callback_target_offset"])
                          for row in sources["primary_table"]], [
            (0, 3, "0xd589"), (1, 1, "0xd5b2"), (2, 2, "0xd7fe"),
            (3, 1, "0xd9b4"), (4, 2, "0xdaab"), (5, 7, "0xdbc6"),
            (6, 8, "0xdc65"),
        ])
        self.assertEqual((sources["table_selected_configuration_call"],
                          sources["table_selected_compare_value"],
                          sources["distinct_bounded_callback_targets"]),
                         ("0xd42d", 1000, 8))
        self.assertEqual(sources["additional_fixed_route"], {
            "configuration_call": "0xd4c2",
            "callback_target_offset": "0xd437", "compare_value": 100,
        })
        transitions = sources["state_transitions"]
        self.assertEqual((transitions["state_byte_address"],
                          transitions["non_state_byte_primary_target"],
                          transitions["state_aware_primary_targets"]),
                         ("0xa", "0xd589", 6))
        self.assertEqual(transitions["non_state_byte_target_flow"], {
            "tested_bit": "bit 2 of byte(0x1348)",
            "clear_argument_to_0xd278": 0,
            "set_argument_to_0xd278": 4,
            "clear_only_helper": {"target": "0x1c6c", "argument": 128},
            "continuation": "0xd546",
        })
        self.assertEqual([
            (row["target"], row["compare_values"], row["argument_to_0xd278"])
            for row in transitions["state_1_rearm_matrix"]
        ], [
            ("0xd5b2", [1800, 2000], 3),
            ("0xd7fe", [600, 4700], 5),
            ("0xd9b4", [1000], 3), ("0xdaab", [1000], 5),
            ("0xdbc6", [1000], 3), ("0xdc65", [1000], 5),
        ])
        self.assertEqual(transitions["shared_delta"], {
            "formula": "low16(word(0x3f6) + word(0x3f8) - word(0x3f4))",
            "targets": ["0xd9b4", "0xdaab", "0xdbc6", "0xdc65"],
            "synthetic_cases": 5,
        })
        thresholds = transitions["non_state_1_threshold_pairs"]
        self.assertEqual(thresholds["comparison"],
                         "signed16(word(0x3fa)) versus signed16(word(0x3f8))")
        self.assertEqual([
            (target, thresholds[target]["side_helper"],
             thresholds[target]["side_condition"])
            for target in ("0xd9b4", "0xdaab", "0xdbc6", "0xdc65")
        ], [
            ("0xd9b4", "0x1b8a", "current > reference"),
            ("0xdaab", "0x1beb", "current < reference"),
            ("0xdbc6", "0x209f", "current > reference"),
            ("0xdc65", "0x210d", "current < reference"),
        ])
        self.assertEqual((thresholds["0xdbc6"]["pre_compare_helper_0x8606_argument"],
                          thresholds["0xdc65"]["pre_compare_helper_0x8606_argument"]),
                         (200, 150))
        self.assertEqual(thresholds["equality_route"], "completion")
        self.assertEqual(thresholds["completion_sequence"], {
            "helper": "0xd546", "argument_to_0xd278": 4,
            "copy": "word(0x3f4) = word(0x3f6)",
        })
        self.assertEqual(thresholds["synthetic_cases"], 28)
        dynamic = transitions["non_state_1_dynamic_arguments"]
        self.assertEqual(dynamic["common"], {
            "helper": "0x8606", "floor": "unsigned max with word(0x3fc)",
            "delta_plus_1_override": 3000,
            "override_applied_after_floor": True,
        })
        self.assertEqual(dynamic["0xd9b4"], {
            "mode": "byte(0x10)",
            "delta": "signed16(word(0x3fa)-word(0x3f8))",
            "flag_clear_bands": [[3, 2000], [5, 1200], [255, 900]],
            "flag_set_bands": [[3, 2000], [5, 1200], [7, 900], [9, 800],
                               [11, 700], [13, 600], [255, 500]],
            "synthetic_cases": 3072,
        })
        self.assertEqual(dynamic["0xdaab"], {
            "mode": "byte(0x10)",
            "delta": "signed16(word(0x3f8)-word(0x3fa))",
            "delta_bands": [[5, 3000], [8, 2000], [10, 1100]],
            "above_10_flag_clear": 900,
            "above_10_flag_set_mode_bands":
                [[1, 900], [3, 800], [5, 700], [7, 600], [255, 500]],
            "synthetic_cases": 6144,
        })
        self.assertEqual((dynamic["flag"], dynamic["synthetic_cases"]),
                         ("bit 4 of byte(0x1162)", 9216))
        self.assertEqual(transitions["0xd7fe_state_dispatch"], {
            "state_1": "state_1_rearm",
            "state_5": "state_5_long_path",
            "state_2": "state_2_cleanup",
            "other_byte_values": "callback_exit",
            "state_2_cleanup": {
                "tested_bit": "bit 2 of byte(0x1348)",
                "clear_argument_to_0xd278": 0,
                "set_argument_to_0xd278": 2,
                "helper": {"target": "0x1c6c", "argument": 128},
                "zeroed_words": ["0x3f8", "0x3f4"],
            },
            "state_dispatch_synthetic_cases": 256,
            "state_2_synthetic_cases": 2,
            "state_5_full_path_resolved": False,
        })
        self.assertEqual(transitions["0xd7fe_state_5_dynamic_argument"], {
            "helper": "0x8606",
            "mode": "byte(0x10)",
            "reference": "signed16(word(0x3f8))",
            "flags": ["bit 4 of byte(0x1162)", "bit 1 of byte(0x1161)"],
            "flag_bit4_clear_mode_bands_above_8":
                [[1, 900], [3, 800], [255, 700]],
            "flag_bit4_set_mode_bands_above_10":
                [[1, 900], [3, 800], [5, 700], [255, 600]],
            "flag_bit4_set_floor": "unsigned max with word(0x3fc)",
            "flag_bit1_overrides_floor": True,
            "synthetic_cases": 14336,
            "callee_side_effects_included": False,
        })
        self.assertEqual(transitions["fixed_route"]["active"],
                         {"target": "0xd437", "compare": 100})
        self.assertEqual(transitions["fixed_route"]["inactive_word_0x3f4_zero"],
                         {"target": "0xd589", "compare": 6000})
        self.assertEqual(transitions["fixed_route"]["inactive_word_0x3f4_nonzero"],
                         {"target": "0xd7fe", "compare": 300})
        self.assertEqual(transitions["fixed_route"]["synthetic_cases"], 4)
        self.assertFalse(transitions["camera_or_mechanical_meaning_confirmed"])
        cmt3 = cmt["cmt3_synchronous_polling"]
        self.assertEqual((cmt3["entry_offset"], cmt3["descriptor_channel"],
                          cmt3["clock_divisor"], cmt3["request_polled"],
                          cmt3["direct_call_count"]),
                         ("0x9b1c", 3, 128, "IR031", 9))
        self.assertTrue(cmt3["interrupt_enable_cleared"])
        self.assertFalse(cmt3["callback_setter_called"])
        self.assertEqual(cmt3["constant_input_call_sites"], {
            "0xcad0": 3, "0xcafd": 3, "0xcb8f": 3,
            "0xcc55": 22, "0xcc80": 10,
        })
        self.assertEqual([row["cmcor"] for row in cmt3["synthetic_scaling_cases"]],
                         [0, 250, 750, 2500, 5500, 65500, 214])
        cmt1 = cmt["cmt1_service"]
        self.assertEqual(cmt1["classification"],
                         "complete byte-state dispatch with gated work")
        self.assertEqual(cmt1["handled_states"], list(range(11)))
        self.assertEqual((cmt1["state_byte"], cmt1["common_stop_helper"]),
                         ("0x2cb", "0x12f0d"))
        self.assertEqual(set(map(int, cmt1["successful_state_stop_call_sites"])),
                         set(range(11)))
        self.assertEqual(cmt1["unconditional_exit"], {
            "invocation_counter_u16": "0x742", "counter_increment": 1,
            "marker_u16": "0x744", "marker_value": "0xffff",
        })
        cmt1_setup = cmt1["setup"]
        self.assertEqual((cmt1_setup["entry_offset"], cmt1_setup["descriptor_channel"],
                          cmt1_setup["clock_divisor"], cmt1_setup["compare_value"],
                          cmt1_setup["counter_initial"]),
                         ("0x12ec1", 1, 8, 399, 0))
        self.assertEqual((cmt1_setup["request_register"],
                          cmt1_setup["interrupt_enable_bit"],
                          len(cmt1_setup["direct_call_sites"])), ("IR029", 5, 6))
        self.assertTrue(cmt1_setup["interrupt_gate_from_argument"])
        selector = cmt1["supervisor_selector"]
        self.assertEqual([(row["input"], row["state"])
                          for row in selector["recognized_pairs"]], [
            ([1, 1], 0), ([2, 2], 1), ([1, 2], 9),
            ([2, 1], 10), ([255, 255], 8),
        ])
        self.assertEqual((selector["synthetic_cases"], selector["first_byte_role"],
                          selector["second_byte_role"]),
                         (7, "mirror selector (diagnostic-bound)",
                          "shutter selector (diagnostic-bound)"))
        self.assertEqual(selector["code_semantics"], {
            "1": {"expected_terminal_status": 1,
                  "single_states": {"mirror": 2, "shutter": 4},
                  "paired_states": [0, 9]},
            "2": {"expected_terminal_status": 0,
                  "single_states": {"mirror": 3, "shutter": 5},
                  "paired_states": [1, 10]},
            "255": "initialize", "physical_endpoint_names_confirmed": False,
        })
        producers = cmt1["direct_state_producer_census"]
        self.assertEqual((producers["immediate_state_pointer_loads"],
                          producers["producer_contexts"], producers["reader_contexts"],
                          producers["literal_state_writes"]), (15, 10, 5, 14))
        self.assertEqual(set(map(int, producers["writer_sites_by_state"])),
                         set(range(11)))
        self.assertEqual(producers["writer_sites_by_state"]["8"],
                         ["0xa3fb", "0x1310b", "0x133ed", "0x13418"])
        self.assertEqual(producers["selector_groups"], {
            "combined_mirror_shutter": [0, 1, 9, 10],
            "mirror_only": [2, 3], "shutter_only": [4, 5],
            "mirror_initialize": [6], "shutter_initialize": [7],
            "combined_initialize_or_safety": [8],
        })
        self.assertFalse(producers["computed_or_indirect_writes_excluded"])
        bookkeeping = cmt1["successful_state_bookkeeping"]
        self.assertEqual(bookkeeping["common"], {
            "normalize_byte": "0x1344 & 0x7f", "refresh_helper": "0x13eda",
            "states": list(range(11)),
        })
        self.assertEqual((bookkeeping["mirror_bound_u16_reset"],
                          bookkeeping["shutter_bound_u16_reset"],
                          bookkeeping["mirror_bound_u32_counter"],
                          bookkeeping["shutter_bound_u32_counter"]),
                         ("0x8b6", "0x85e", "0x135c", "0x1360"))
        self.assertEqual(bookkeeping["counter_groups"], {
            "both": [0, 8], "mirror_only": [2, 6, 9],
            "shutter_only": [4, 7, 10], "neither": [1, 3, 5],
        })
        self.assertEqual((bookkeeping["synthetic_counter_cases"],
                          bookkeeping["counter_width_bits"]), (33, 32))
        self.assertEqual(bookkeeping["incremented_u32_by_state"]["9"], ["0x135c"])
        self.assertEqual(bookkeeping["incremented_u32_by_state"]["10"], ["0x1360"])
        corrections = cmt1["code_2_corrections"]
        self.assertEqual(corrections["mirror_bound"], {
            "states": [1, 3], "destination": "word(0x8b2) + 0xdc6",
            "value": "low16(word(0x88786) - word(0x8c2))",
        })
        self.assertEqual(corrections["shutter_bound"], {
            "states": [1, 5], "destination": "word(0x85a) + 0xfa6",
            "value": "low16(-(word(0x88806) + word(0x86e)))",
        })
        self.assertEqual((corrections["mixed_states_9_10_direct_correction_writes"],
                          corrections["synthetic_arithmetic_cases"],
                          corrections["value_width_bits"]), (0, 5, 16))
        self.assertFalse(corrections["callee_side_effects_excluded"])
        sink = cpu["common_text_sink_candidate"]
        self.assertEqual((sink["bsr_a_shaped_references"], sink["nearby_printable_routes"],
                          sink["distinct_nearby_printable_literals"],
                          sink["mirror_shutter_labels_routed"]), (220, 160, 150, 6))
        self.assertEqual(sink["classification"], "SCI1 diagnostic line staging")
        self.assertEqual(sink["line_buffer"], {
            "base": "0x1c2", "cursor": "0x2c3", "capacity": 256,
            "flush_target": "0x717d",
        })
        self.assertEqual(sink["sender"]["pending_requests"],
                         ["IR220 (SCI1 TXI1)", "IR221 (SCI1 TEI1)"])
        self.assertEqual(sink["sender"]["sci1_control"], "0x8a022")
        for label, check in cpu["pointer_checks"].items():
            self.assertEqual(check["instruction_references"], 1, label)
            if label != "KB582CPU project RX113":
                self.assertEqual(check["exact_pointer_occurrences"], 1, label)
                self.assertIn("common_text_sink_call", check, label)
                expected_class = "failure" if "Timer" in label else "initialization"
                self.assertEqual(check["diagnostic_class"], expected_class, label)


if __name__ == "__main__":
    unittest.main()
