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


if __name__ == "__main__":
    unittest.main()
