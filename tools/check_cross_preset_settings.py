"""K-3 III 2.20: every setting of the Cross Processing presets, and the maker-note record of a recipe.

Synthetic selector input at the dispatch boundary, as in check_cross_presets.
The maker-note part reads the tag reader and its code tables from the image
and runs one Make with the record the reader would store. The camera UI, the
code that writes the tag and JPEG pixels are not part of the test.

Needs capstone for the reading of the tag reader.
"""

import argparse
import json
from pathlib import Path
import struct

from check_cross_processing import FLAGS, LUT_POINTERS, SELECT, require, transform
from check_cross_presets import DISPATCH, RECORD_INPUT
from k3iii_color_engine import Engine
import k3iii_tuning_emulator as fw


COORDINATOR = 0x547BB22C            # object whose records the selection reads; filled at run time
WORKING, BEFORE_PRESETS, PRESETS = 0x38, range(0x58, 0x118, 0x20), (0x118, 0x138, 0x158)
# Word numbers in a record. Word 0 is the Custom Image.
SLIDERS = {"saturation": 1, "hue": 2, "key": 3, "contrast": 4, "highlight": 5, "shadow": 6, "sharpness": 8}
SHARPNESS_KIND, TONING = 7, 13
READER, READER_END, GETTER = 0x52F7F9C8, 0x52F80A90, 0x52F9D718     # tag 0x0235 -> shooting information
STARTUP = (0x52F560B8, 0x52F57000)  # copies the code tables from the image into vectors
NAMES = {number: name for name, number in fw.MODES.items()}
# In-camera development of a ColorChecker DNG with Cross Processing: what ExifTool prints for the JPEG.
JPEG = {"sha256": "bde060e76d7076c5e2975c931d6fa5e11a19d75ea0ec1abe7a94f2d055ba6382", "firmware": "2.12",
        "cross_process_params_0x0235": [4, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1]}


def menu(words):
    """A record on the menu scale; the Custom Image, sharpness kind and toning code stay as stored."""
    return {"mode": words[0], **{name: words[word] - 4 for name, word in SLIDERS.items()},
            "sharpness_kind": words[SHARPNESS_KIND], "toning": words[TONING]}


def decode(values, elements):
    """The record the reader stores for the bytes of tag 0x0235: 14 words, then the tables of R, G and B."""
    record = [0] * 17
    for row in elements:
        value = values[row["element"]]
        if "entries" in row:
            if row["signed"]:
                value = (value ^ 0x80) - 0x80
            value = row["entries"][str(value)]          # KeyError: not a value in the camera's table
        if row["element"] != 13:
            for word in row["words"]:
                record[word] = value
    flags = values[13]                                  # 0x52f80440: elements 14 to 16 count only when the low nibble is 1
    if flags & 15 == 1:
        record[10:13] = [(-v if flags & bit else v) & 0xFFFF for v, bit in zip(values[14:17], (0x10, 0x20, 0x40))]
    return record


def expected(engine, words, space):
    """Colour registers of the public engine for a record."""
    mode, settings = NAMES[words[0]], menu(words)
    return {"cc0": engine.cc0(mode, saturation=settings["saturation"], adobe_rgb=space == "adobergb"),
            "yc": engine.yc(mode, hue=settings["hue"]),
            "ycof": [0, *engine.chroma_offset(mode, max(0, words[TONING] - 8), space)]}


def tag_reader(rtos):
    """From the code: which record word each element of the tag goes to, and through which code table."""
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs

    def walk(lo, hi):
        low = {}
        for ins in Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(rtos[lo - fw.BASE:hi - fw.BASE], lo):
            first, _, rest = ins.op_str.partition(", ")
            number = int(rest[1:], 0) if rest[:1] == "#" else None
            if ins.mnemonic == "movw":
                low[first] = number
            yield ins.mnemonic, first, rest, number, low

    rows, row, index, based = [], None, None, 0
    for name, first, rest, number, low in walk(READER, READER_END):
        if name == "mov" and first == "r1" and number is not None:
            index = number
        elif name == "bl" and int(first[1:], 0) == GETTER:
            row = {"element": index, "words": []}
            rows.append(row)
        elif name == "movt" and row and not row["words"]:
            row.setdefault("vector", number << 16 | low[first])
        elif name == "sxtb" and row and not row["words"]:
            row["signed"] = True                        # the tag byte is sign-extended before the search
        elif name in ("ldrh", "ldrsh") and row and not row["words"]:
            row.setdefault("keys", "h" if name == "ldrsh" else "H")
        elif name == "add" and (first, rest) == ("r4", "r4, #0x3a000"):
            based += 1
        elif name in ("add", "addne") and rest.startswith("r4, #"):
            low[first] = int(rest[5:], 0)
        elif name.startswith("strh"):
            register = rest.strip("[]").split(", ")[-1]
            row["words"].append((0x3A000 + low[register] - RECORD_INPUT - 2) // 2)
    require(based == 1 and [r["element"] for r in rows] == [*range(14), 18, 14, 15, 16], "tag reader")

    wanted, sources, vector, size = {r["vector"] for r in rows if "vector" in r}, {}, None, None
    for name, first, rest, number, low in walk(*STARTUP):
        if name == "mov" and first == "r0" and number is not None:
            size = number                               # bytes of the vector about to be allocated
        elif name == "movt":
            constant = number << 16 | low.get(first, 0)
            if constant in wanted:
                vector = constant
            elif vector and fw.BASE <= constant < fw.BASE + len(rtos):
                sources.setdefault(vector, (constant, size // 4))
                vector = None
    for r in rows:
        signed, keys = r.pop("signed", False), r.pop("keys", "H")
        if "vector" in r:
            source, count = sources[r.pop("vector")]
            pairs = [struct.unpack_from("<Bx" + keys, rtos, source - fw.BASE + 4 * i) for i in range(count)]
            r.update(table=hex(source), signed=signed, entries={str(key): stored for stored, key in pairs})
    return rows


def replay(rtos):
    engine = Engine.load()
    tables = [fw.read_table(rtos, ptr, 256, "H") for ptr in fw.read_table(rtos, LUT_POINTERS, 3, "I")]
    runs = 0

    def make(code, space="srgb", change=None, shot=None):
        """One Make on a fresh machine. `change` rewrites a word of a coordinator record and `shot` is the
        record in the shooting information; both are written when the dispatch is entered."""
        nonlocal runs
        runs += 1
        tuning = fw.StillTuning(rtos)
        e = tuning.e
        for offset in FLAGS:
            e.w8(tuning.info + offset, 1)
        seen = []

        def supply(em):
            em.w8(tuning.shooting_info + RECORD_INPUT, code)
            if shot:
                em.u.mem_write(tuning.shooting_info + RECORD_INPUT + 2, struct.pack("<17H", *shot))
            if change:
                em.u.mem_write(COORDINATOR + change[0] + 2 * change[1], struct.pack("<H", change[2]))

        def observe(em):
            require(em.reg("r0") == COORDINATOR, "coordinator")
            seen.append((em.r32(COORDINATOR + 0x34) - COORDINATOR, bytes(em.read(COORDINATOR, 0x178))))

        e.watch[DISPATCH] = supply
        e.watch[SELECT] = observe
        out = tuning.make(fw.MODES["cross-processing"], adobe_rgb=space == "adobergb")
        require(not out.asserts and len(seen) == 1, "Make")
        offset, block = seen[0]
        words, tail = list(struct.unpack_from("<14H", block, offset)), list(block[offset + 28:offset + 32])
        reg, settings = out.registers, menu(words)
        colour = {"cc0": reg.cc0.ravel().tolist(), "yc": reg.yc.ravel().tolist(), "ycof": list(reg.ycof)}
        common, curves = out.gamma_curve.tolist(), [out.channel_curves[k].tolist() for k in "rgby"]
        require(colour == expected(engine, words, space), "colour registers")
        require(common == engine.gamma(NAMES[words[0]], **{k: settings[k] for k in ("key", "contrast", "highlight", "shadow")}),
                "common curve")
        require(curves == transform(common, [tables[j] for j in tail[:3]]), "channel curves")
        return {"offset": offset, "block": block, "words": words, "tail": tail, "colour": colour,
                "common": common, "curves": curves}

    presets, plain = [], None
    for code, offset in zip((2, 3, 4), PRESETS):
        row = {"input": code, "offset": hex(offset)}
        for space in ("srgb", "adobergb"):
            run = make(code, space)
            require(run["offset"] == offset and NAMES[run["words"][0]] == "muted", "preset record")
            row.update(u16=run["words"], bytes_28_31=run["tail"], menu=menu(run["words"]))
            row[space] = run["colour"]
            plain = plain or run
        presets.append(row)

    def stored(offset):
        block = plain["block"]
        return {"offset": hex(offset), "u16": list(struct.unpack_from("<14H", block, offset)),
                "bytes_28_31": list(block[offset + 28:offset + 32])}

    require([stored(o)["u16"] for o in PRESETS] == [row["u16"] for row in presets], "records in the coordinator")

    def changed(word, value):
        """Preset 1 with one word of its record replaced; `make` compares the result with the engine."""
        run = make(2, change=(PRESETS[0], word, value))
        require(run["words"] == plain["words"][:word] + [value] + plain["words"][word + 1:], "changed record")
        return run

    toning = [changed(TONING, code)["colour"]["ycof"][1:] for code in range(9, 17)]
    require(len({tuple(row) for row in toning}) == 8, "toning colours")
    menu_number = changed(TONING, 1)["colour"]["ycof"][1:]     # the record holds the tuning code, not the menu number
    for value in (0, 4):                                        # Muted has no hue
        run = changed(SLIDERS["hue"], value)
        require(all(run[key] == plain[key] for key in ("colour", "common", "curves")), "hue word")
    saturation = [changed(SLIDERS["saturation"], value)["colour"]["cc0"] for value in range(8)]
    require(len({tuple(row) for row in saturation + [plain["colour"]["cc0"]]}) == 9, "saturation steps")
    tone = [changed(SLIDERS[name], 6)["common"] != plain["common"] for name in ("highlight", "shadow")]
    require(all(tone), "highlight and shadow words")

    elements = tag_reader(rtos)
    shot = decode(JPEG["cross_process_params_0x0235"], elements)
    before = [stored(offset) for offset in BEFORE_PRESETS]
    run = make(5, shot=shot)
    require(run["offset"] == WORKING and run["words"] + run["tail"][:3] == shot, "record from the shooting information")
    return {"rtos_sha256": fw.RTOS_SHA256, "dispatch": hex(DISPATCH), "coordinator": hex(COORDINATOR),
            "word_numbers": {"mode": 0, **SLIDERS, "sharpness_kind": SHARPNESS_KIND, "toning": TONING},
            "presets": presets, "records_before_presets": before,
            "controls": {"record": hex(PRESETS[0]), "toning_codes_9_to_16_cb_cr": toning,
                         "toning_code_1_cb_cr": menu_number, "hue_values_without_effect": [0, 4],
                         "saturation_values_0_to_7_distinct_cc0": len({tuple(row) for row in saturation}),
                         "highlight_and_shadow_change_common_curve": tone},
            "tag_0x0235": {"reader": hex(READER), "getter": hex(GETTER), "startup": hex(STARTUP[0]),
                           "record": hex(RECORD_INPUT + 2), "elements": elements},
            "camera_jpeg": {**JPEG, "record": shot, "mode": NAMES[shot[0]],
                            "equal_records": [row["offset"] for row in before
                                              if row["u16"] + row["bytes_28_31"][:3] == shot],
                            "dispatch": 5, "selected": hex(run["offset"]), "srgb": run["colour"],
                            "rgby_at_32": [curve[32] for curve in run["curves"]]},
            "make_runs": runs,
            "scope": "Injected dispatch byte and record words, default sRGB unless stated. Tag reader and code tables "
                     "read from the image, not executed. The JPEG values were read with ExifTool; the photograph is "
                     "not published. No inference about the UI, the tag writer, ISP pixels or JPEG."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    record = replay(fw.load_rtos(args.decoded))
    if args.compare:
        require(record == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(record, indent=2))
