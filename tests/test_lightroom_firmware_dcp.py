import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_lightroom_firmware_dcp import check_validation_file


class TestLightroomFirmwareDcpValidation(unittest.TestCase):
    def test_validation_json_invariants(self):
        summary = check_validation_file()
        self.assertEqual(summary["cameras"], 3)
        self.assertEqual(summary["cases"], 14)
        self.assertEqual(summary["in_camera_developments_jpegs"], 25)
        self.assertEqual(summary["in_camera_developments_cases"], 31)


if __name__ == "__main__":
    unittest.main()
