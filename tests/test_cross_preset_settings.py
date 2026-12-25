"""Check the public record of the Cross Processing preset settings without firmware."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_preset_settings as settings

# K-3 II 1.12 records as [Custom Image, saturation, hue or toning, key, contrast, sharpness, R, G, B]
# (analysis/cross-color-path.json of the K-3 II analysis): presets 1 to 3, then the five fixed records.
K3II_MODES = {0: "natural", 3: "landscape", 4: "vibrant", 5: "muted"}
K3II = ([5, 8, 8, 6, 0, 6, 0, 1, 2], [5, 4, 4, 8, 1, 2, 2, 1, 0], [5, 5, 2, 5, 3, 3, 2, 0, 1],
        [5, 4, 4, 8, 1, 2, 2, 1, 0], [4, 4, 4, 4, 4, 4, 1, 0, 2], [0, 4, 4, 4, 4, 3, 0, 2, 1],
        [5, 0, 0, 8, 7, 2, 0, 2, 1], [3, 7, 7, 5, 8, 3, 0, 1, 2])
# Maker-note Image Tone numbers, as in compare_camera_jpeg.IMAGE_TONE.
IMAGE_TONE = ("natural", "bright", "portrait", "landscape", "vibrant", "monochrome", "muted", "reversal-film",
              "bleach-bypass", "radiant", "cross-processing", "flat", "satobi", "harubeni", "katen", "kyushu",
              "fuyuno", "gold")


def load(name):
    return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))


class CrossPresetSettings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = load("cross-preset-settings.json")
        cls.engine = settings.Engine.load()
        cls.elements = cls.record["tag_0x0235"]["elements"]

    def test_same_records_as_the_curve_comparison(self):
        old = load("cross-presets.json")
        self.assertEqual(self.record["rtos_sha256"], old["rtos_sha256"])
        for row, before in zip(self.record["presets"], old["records"], strict=True):
            self.assertEqual(row["menu"], settings.menu(row["u16"]))
            self.assertEqual([row[k] for k in ("input", "offset")], [before[k] for k in ("input", "offset")])
            self.assertEqual([row["menu"][k] for k in ("mode", "key", "contrast")],
                             [before[k] for k in ("mode", "key", "contrast")])
            self.assertEqual(row["bytes_28_31"][:3], before["rgb_indices"])

    def test_word_order_is_the_still_block_order(self):
        fw = settings.fw
        self.assertEqual(self.record["word_numbers"],
                         {"mode": 0, "saturation": fw.SATURATION - fw.MODE, "hue": fw.HUE - fw.MODE,
                          "key": fw.KEY - fw.MODE, "contrast": fw.CONTRAST - fw.MODE,
                          "highlight": fw.HIGHLIGHT_CONTRAST - fw.MODE, "shadow": fw.SHADOW_CONTRAST - fw.MODE,
                          "sharpness": fw.SHARPNESS - fw.MODE, "sharpness_kind": fw.SHARPNESS_KIND - fw.MODE,
                          "toning": fw.TONING - fw.MODE})

    def test_presets_are_muted_without_toning(self):
        self.assertEqual([[row["menu"][k] for k in ("saturation", "key", "contrast", "sharpness", "toning")]
                          for row in self.record["presets"]], [[4, 2, -4, 2, 0], [0, 4, -3, -2, 0], [1, 1, -1, -1, 0]])
        for row in self.record["presets"]:
            self.assertEqual(settings.NAMES[row["menu"]["mode"]], "muted")
            self.assertEqual((row["menu"]["highlight"], row["menu"]["shadow"], row["u16"][9:13]), (0, 0, [0] * 4))
            for space in ("srgb", "adobergb"):
                self.assertEqual(row[space], settings.expected(self.engine, row["u16"], space))
                self.assertEqual(row[space]["ycof"], [0, 0, 0])
        factory, second = self.engine.modes["muted"]["factory_settings"], self.record["presets"][1]["menu"]
        for name in ("saturation", "key", "contrast", "sharpness", "toning"):      # preset 2 is Muted as shipped
            self.assertEqual(second[name], factory[name])

    def test_controls(self):
        controls = self.record["controls"]
        self.assertEqual(controls["toning_codes_9_to_16_cb_cr"],
                         [list(self.engine.chroma_offset("muted", colour)) for colour in range(1, 9)])
        self.assertEqual(controls["toning_code_1_cb_cr"], [0, 0])
        self.assertEqual(len({tuple(self.engine.yc("muted", hue=hue)) for hue in range(-4, 5)}), 1)
        self.assertEqual(controls["saturation_values_0_to_7_distinct_cc0"], 8)
        self.assertEqual(controls["highlight_and_shadow_change_common_curve"], [True, True])
        self.assertEqual(self.record["make_runs"], 6 + 8 + 1 + 2 + 8 + 2 + 1)

    def test_same_settings_as_k3ii(self):
        rows = self.record["presets"] + self.record["records_before_presets"][:5]
        for row, other in zip(rows, K3II, strict=True):
            words = row["u16"]
            self.assertEqual(settings.NAMES[words[0]], K3II_MODES[other[0]])
            self.assertEqual([*words[1:5], words[8], *row["bytes_28_31"][:3]], other[1:])
            self.assertEqual(words[13], 0)         # the K-3 II passes the hue word of Muted as its toning colour
        extra = self.record["records_before_presets"][5]
        self.assertEqual((extra["offset"], extra["u16"]), ("0xf8", self.record["records_before_presets"][2]["u16"]))

    def test_tag_tables(self):
        by_element = {row["element"]: row for row in self.elements}
        self.assertEqual({e: row["words"] for e, row in by_element.items()},
                         {0: [0], 1: [1], 2: [2], 3: [3], 4: [4], 5: [8], 6: [13], 7: [14], 8: [15], 9: [16],
                          10: [5], 11: [6], 12: [9], 13: [10, 11, 12], 14: [], 15: [], 16: [], 18: [7]})
        modes = by_element[0]["entries"]
        self.assertEqual(by_element[0]["table"], "0x539076bc")
        self.assertEqual([settings.NAMES[modes[str(code)]] for code in range(len(IMAGE_TONE))], list(IMAGE_TONE))
        for element in (1, 2, 3, 4, 5, 10, 11):
            self.assertTrue(by_element[element]["signed"])
            self.assertEqual(by_element[element]["entries"], {str(value): value + 4 for value in range(-4, 5)})
        self.assertEqual(by_element[6]["entries"], {"0": 0, **{str(colour): colour + 8 for colour in range(1, 9)}})

    def test_decode(self):
        self.assertEqual(settings.decode([6, 4, 252, 2, 0xFC, 255, 8, 2, 0, 1, 1, 254, 0, 0x51, 3, 5, 7, 9, 0], self.elements),
                         [7, 8, 0, 6, 0, 5, 2, 1, 3, 0, 0xFFFD, 5, 0xFFF9, 16, 2, 0, 1])   # flags 0x51: -3, +5, -7
        with self.assertRaises(KeyError):
            settings.decode([99] + [0] * 18, self.elements)

    def test_camera_jpeg_is_a_fixed_record(self):
        jpeg = self.record["camera_jpeg"]
        self.assertEqual({k: jpeg[k] for k in settings.JPEG}, settings.JPEG)
        shot = settings.decode(jpeg["cross_process_params_0x0235"], self.elements)
        self.assertEqual(shot, jpeg["record"])
        self.assertEqual((jpeg["mode"], jpeg["equal_records"], jpeg["dispatch"], jpeg["selected"]),
                         ("vibrant", ["0x78"], 5, "0x38"))
        fixed = self.record["records_before_presets"][1]
        self.assertEqual(fixed["u16"] + fixed["bytes_28_31"][:3], shot)
        self.assertEqual(settings.menu(shot) | {"mode": 0, "sharpness_kind": 0},
                         dict.fromkeys(settings.menu(shot), 0))            # every setting at the centre, no toning
        self.assertEqual(jpeg["srgb"], settings.expected(self.engine, shot, "srgb"))
        self.assertNotIn(shot, [row["u16"] + row["bytes_28_31"][:3] for row in self.record["presets"]])


if __name__ == "__main__":
    unittest.main()
