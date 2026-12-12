import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DrivePathResidualEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(
            (ROOT / "analysis" / "drive-path-residuals.json").read_text(encoding="utf-8")
        )

    def test_literal_shape_partition(self):
        shapes = self.data["by_drive_and_literal_shape"]
        self.assertEqual(
            sum(row["format_templates"] + row["fixed_literals"]
                for row in shapes.values()),
            self.data["paths_outside_two_direct_reference_censuses"],
        )
        self.assertEqual({drive: row["fixed_literals"] for drive, row in shapes.items()},
                         {"A": 1, "C": 1, "I": 0})

    def test_interior_references_are_tail_tokens(self):
        shapes = self.data["by_drive_and_literal_shape"]
        tokens = self.data["interior_tail_tokens"]
        self.assertEqual(set(tokens), {"C", "I"})
        self.assertTrue(all(row["token_is_nul_terminated_path_tail"]
                            for row in tokens.values()))
        self.assertEqual(sum(row["path_literals"] for row in tokens.values()),
                         self.data["paths_with_interior_movw_movt_value"])
        self.assertEqual(tokens["C"]["movw_movt_references"],
                         tokens["C"]["bounded_length_calls"]
                         + tokens["C"]["other_string_calls"])
        self.assertEqual(tokens["I"]["movw_movt_references"],
                         tokens["I"]["registration_calls"]
                         + tokens["I"]["exact_comparison_calls"])
        for drive, row in tokens.items():
            self.assertEqual(row["path_literals"],
                             shapes[drive]["paths_with_interior_movw_movt_value"])

    def test_comparison_and_fixed_literal_scope(self):
        probe = self.data["interior_tail_token_compare_probe"]
        self.assertEqual(probe["executed_cases"], 4)
        for key in ("exact_copy_zero", "case_changed_nonzero",
                    "longer_positive", "shorter_negative"):
            self.assertTrue(probe[key])
        audit = self.data["fixed_literal_reference_audit"]
        self.assertEqual(set(audit), {"A", "C"})
        for row in audit.values():
            self.assertEqual(row["literal_count"], 1)
            self.assertEqual(row["unaligned_or_aligned_pointer_words"], 0)
            self.assertEqual(row["exact_a32_movw_movt"], 0)
            self.assertEqual(row["a32_pc_relative_add_sub"], 0)

        shape = self.data["I_format_template_shape"]
        self.assertEqual(shape["template_count"], 4)
        self.assertEqual(shape["one_directory_component"], 4)
        self.assertEqual(shape["exact_four_digit_decimal_specifier"], 4)
        self.assertEqual(shape["three_byte_extension"], 4)
        self.assertEqual(shape["extension_family_sizes"], [1, 3])

        i_audit = self.data["I_full_template_reference_audit"]
        self.assertEqual(i_audit["template_count"], 4)
        for key in ("unaligned_or_aligned_pointer_words", "exact_a32_movw_movt",
                    "exact_thumb2_movw_movt", "a32_pc_relative_add_sub",
                    "thumb_pc_relative_adr", "aligned_self_relative_u32_entries",
                    "unclassified_s16_candidates",
                    "templates_with_any_audited_reference"):
            self.assertEqual(i_audit[key], 0)
        self.assertEqual(i_audit["aligned_self_relative_s16_candidates"], 6)
        self.assertEqual(i_audit["s16_candidates_that_are_immediate_zero_padding"], 3)
        self.assertEqual(i_audit["s16_candidates_that_are_printable_ascii_bytes"], 3)

        control = self.data["thumb_reference_positive_control"]
        self.assertTrue(control["literal_is_separate_from_path_ranges"])
        self.assertEqual(control["thumb_movw_movt_references"], 1)
        self.assertEqual(control["executed_original_append_cases"], 2)
        self.assertTrue(control["append_order_verified_without_exporting_text"])

        gate = self.data["extra_drive_normal_gate_probe"]
        self.assertEqual(gate["executed_gate_cases"], 2)
        self.assertEqual(gate["zero_gate_file_service_calls"], 0)
        self.assertEqual(gate["nonzero_gate_service_sequence"], [
            "source_open", "source_size", "source_read", "source_close",
            "extra_open", "extra_transfer", "extra_close",
        ])
        self.assertTrue(gate["nonzero_gate_transfer_uses_modeled_handle_and_count"])
        self.assertEqual(gate["normal_continuation_rejoined_cases"], 2)

        helper = self.data["extra_drive_gate_helper_probe"]
        self.assertEqual(helper["executed_cases"], 4)
        self.assertEqual(helper["return_values"], [0, 0, 0, 7])
        self.assertEqual(helper["short_circuit_event_counts"], [1, 2, 3, 3])
        self.assertTrue(helper["nonzero_requires_upstream_predicate_probe_and_final_result"])

    def test_i_string_pool_context_and_positive_control(self):
        context = self.data["I_string_pool_context_probe"]
        self.assertEqual(context["window_bytes"], 4096)
        self.assertEqual(context["window_ascii_strings"], 100)
        self.assertEqual(context["window_strings_with_line_break"], 81)
        self.assertEqual(context["window_strings_with_format_marker"], 75)
        self.assertEqual(context["window_I_path_templates"], 4)
        self.assertEqual(context["window_unique_directly_referenced_strings"], 2)
        self.assertEqual(context["window_aligned_pointer_references"], 0)
        self.assertEqual(context["window_a32_movw_movt_references"], 2)
        self.assertEqual(context["window_thumb2_movw_movt_references"], 0)
        self.assertEqual(context["whole_rtos_ascii_strings"], 46018)
        self.assertEqual(context["whole_rtos_unique_directly_referenced_strings"], 30132)
        self.assertEqual(context["C_comparison_template_count"], 16)
        self.assertEqual(context["C_comparison_windows"], 8)
        self.assertEqual(context["C_comparison_window_ascii_strings"], 931)
        self.assertEqual(context["C_comparison_window_unique_directly_referenced_strings"], 730)
        self.assertEqual(context["executed_positive_control_cases"], 3)
        self.assertEqual(context["distinct_referenced_literals_selected"], 2)
        self.assertEqual(context["no_delivery_control_cases"], 1)
        self.assertTrue(context["both_deliveries_reach_same_modeled_sink"])
        self.assertTrue(context["modeled_payload_forwarded_unchanged"])

    def test_extra_drive_claim_cleanup_and_manager_binding(self):
        flow = self.data["extra_drive_claim_argument_flow_probe"]
        self.assertEqual(flow["executed_cases"], 3)
        self.assertEqual(flow["numeric_argument_left_shift_bits"], 20)
        self.assertEqual(flow["claim_derived_right_shift_bits"], 9)
        self.assertEqual(flow["combined_argument_to_derived_shift_bits"], 11)
        self.assertTrue(flow["input_object_forwarded_unchanged"])

        lifecycle = self.data["extra_drive_slot_lifecycle_probe"]
        self.assertEqual(lifecycle["executed_cases"], 4)
        for key in ("empty_claim_succeeds_and_sets_three_fields",
                    "occupied_claim_fails_without_mutation",
                    "occupied_release_succeeds_and_clears_three_fields",
                    "empty_release_reports_no_change"):
            self.assertTrue(lifecycle[key])

        cleanup = self.data["extra_drive_cleanup_lifecycle_probe"]
        self.assertEqual(cleanup["executed_cases"], 2)
        self.assertTrue(cleanup["manager_failure_preserves_claim"])
        self.assertTrue(cleanup["manager_success_reaches_original_release"])
        self.assertTrue(cleanup["successful_cleanup_clears_three_fields"])

        binding = self.data["extra_drive_service_binding_probe"]
        self.assertEqual(binding["executed_constructors"], 1)
        self.assertEqual(binding["constructor_state_words_zeroed"], 10)
        self.assertTrue(binding["gate_and_transfer_use_same_manager_vtable"])
        self.assertEqual(binding["bound_vslots"], [
            "followup_0x14", "cleanup_0x18", "open_0x20", "close_0x24",
            "read_0x28", "transfer_0x2c", "size_0x34", "prepare_0x84",
        ])

        transitions = self.data["extra_drive_manager_transition_probe"]
        self.assertEqual(transitions["executed_cases"], 5)
        self.assertEqual(transitions["followup_inactive_backend_sequence"],
                         ["backend_20", "backend_24"])
        self.assertEqual(transitions["followup_active_backend_sequence"], [])
        self.assertEqual(transitions["cleanup_active_backend_sequence"], ["backend_28"])
        self.assertEqual(transitions["prepare_inactive_backend_sequence"], ["backend_80"])
        self.assertEqual(transitions["prepare_active_backend_sequence"],
                         ["backend_28", "backend_80", "backend_24"])
        self.assertTrue(transitions["cleanup_success_clears_active_table_entry"])

        registered = self.data["extra_drive_registered_volume_probe"]
        self.assertEqual(registered["executed_claim_values"], 3)
        self.assertEqual(registered["factory_record_index"], 11)
        self.assertEqual(registered["provider_slot_index"], 5)
        self.assertEqual(registered["descriptor_kind"], 5)
        self.assertTrue(registered["factory_registration_and_claim_use_same_descriptor"])
        self.assertTrue(registered["hidden_selector_matches_registered_record"])
        self.assertEqual(registered["maximum_claim_derived_value"], 0x7FFFFF)
        self.assertEqual(registered["exfat_selector_threshold"], 0x0403FFFF)
        self.assertLess(registered["maximum_claim_derived_value"],
                        registered["exfat_selector_threshold"])
        self.assertTrue(registered["all_u32_claim_values_below_exfat_threshold"])
        self.assertEqual(registered["claimed_and_released_backend"], "FatFileSystem")

    def test_registered_volume_matches_independent_update_records(self):
        volume = json.loads(
            (ROOT / "analysis" / "update-volume-path-checks.json").read_text(
                encoding="utf-8")
        )
        registration = next(
            row for row in volume["results"]
            if row["group"] == "factory-entry-to-volume-registration"
        )["observed"]
        registered = self.data["extra_drive_registered_volume_probe"]
        self.assertEqual(registration["capacity"], 12)
        self.assertEqual(registration["letters"][-1:], "W")
        self.assertEqual(registration["provider_indices"][-1],
                         registered["provider_slot_index"])
        self.assertEqual(len(registration["letters"]) - 1,
                         registered["factory_record_index"])

        interface = json.loads(
            (ROOT / "analysis" / "update-file-interface-checks.json").read_text(
                encoding="utf-8")
        )
        selector_inputs = {
            (row["inputs"]["descriptor_byte14"],
             row["inputs"]["descriptor_word18"])
            for row in interface["results"]
            if row["group"] == "backend-numeric-selector"
        }
        boundary = registered["exfat_selector_threshold"]
        self.assertIn((0, boundary), selector_inputs)
        self.assertIn((0, boundary + 1), selector_inputs)


if __name__ == "__main__":
    unittest.main()
