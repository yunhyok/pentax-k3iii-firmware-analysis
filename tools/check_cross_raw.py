"""Replay the K-3 III 2.20 RAW development Cross Processing parameter handler.

The panel, model, property buffers, saved slots and original shot are fixtures.
Stop after the handler calls the setter, before the panel refresh. Hand the
resulting still settings to the separate Make routine with nominal gain.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_cross_processing import FLAGS, SELECT, require
from check_cross_presets import DISPATCH, RECORD_INPUT
import k3iii_tuning_emulator as fw


PANEL_HANDLER = 0x5273757C
AFTER_SET = 0x52737618
SET_TYPE = 0x529CBD24
RAW_MODEL = 0x545A69D4
SLOT_BASE = 0x545A01FC + 0x2EB
ROW = 13
MODE = fw.MODES["cross-processing"]
REFRESH = 0x1B2
WINDOW = slice(fw.REGISTER_IMAGE, fw.REGISTER_IMAGE + 0x4F68)
ROOT = Path(__file__).resolve().parents[1]


def slot_bytes(block):
    """Make a 20-byte in-memory slot from a simulated still-property block."""
    return (block[0x266A:0x266B] + block[0x264F:0x2657] + block[0x265B:0x265D]
            + block[0x265E:0x2664] + block[0x266B:0x266E])


class RawCase:
    def __init__(self, rtos):
        t = self.t = fw.StillTuning(rtos)
        e = self.e = t.e
        for x in FLAGS:
            e.w8(t.info + x, 1)
        for guard in (0x5459E484, 0x545A018C, 0x545A65B8, 0x545A65B0):
            e.w8(guard, 1)
        self.block = t.shooting_info + fw.STILL_BLOCK
        self.original = e.alloc(0x4ED0)
        manager = e.alloc(0x40)
        e.w32(RAW_MODEL + 0x1C, manager)
        e.w32(manager, self.block)
        e.w32(manager + 4, e.alloc(0x4ED0))
        e.w32(RAW_MODEL + 0x44, self.original)
        e.w8(RAW_MODEL + 0xC4, ROW)
        e.w8(self.original + fw.MODE, MODE)
        # Metadata property 0x38 = 2 admits the eight-entry index map.
        e.w32(0x545A0D54 + 0x198 + 4 * 0x38, 2)
        self.panel, page, row, self.item = (e.alloc(0x300) for _ in range(4))
        e.w32(self.panel + 0x198, page)
        e.w8(self.panel + 0x1BA, 9)
        e.w32(page + 0x1B8, page + 0x200)
        e.w32(page + 0x200, row)
        e.w32(row + 0x17C, row + 0x200)
        e.w32(row + 0x180, 3)
        e.w32(row + 0x208, self.item)
        self.changes = []
        e.watch[SET_TYPE] = lambda em: self.changes.append((em.reg("r1"), em.reg("r2")))
        e.watch[AFTER_SET] = lambda em: em.u.reg_write(em._reg.UC_ARM_REG_PC, fw.STOP)
        self.code = t.shooting_info + RECORD_INPUT

    def prepare(self, index):
        e = self.e
        self.changes.clear()
        e.w32(self.item + 0x188, index)
        e.call(PANEL_HANDLER, self.panel)
        require(self.changes == [(ROW, index)] and e.r8(RAW_MODEL + 0x15E) == index, "index conversion")
        e.w8(self.block + fw.MODE, MODE)
        e.w32(self.block + fw.EXPOSURE_GAIN, 0x2000)

    def apply(self, index, refresh=False):
        self.prepare(index)
        e, t = self.e, self.t
        e.w8(t.obj + REFRESH, int(refresh))
        before = e.read(self.block, 0x4ED0)
        codes, records = [], []
        e.watch[DISPATCH] = lambda em: codes.append(em.r8(self.code))
        e.watch[SELECT] = lambda em: records.append(em.read(em.r32(em.reg("r0") + 0x34), 32))
        e.call(fw.MAKE_STILL, t.obj, t.info)
        require(not e.asserts and not e.bad_access and len(codes) == len(records) == 1, "Make")
        gamma = e.r32(t.obj + fw.GAMMA_OBJECT)
        return before, codes[0], (records[0], e.read(gamma, 512), e.read(gamma + 0x2A08, 2048),
                                  e.read(t.info, fw.INFO_SIZE)[WINDOW])


def direct(rtos, code):
    """Earlier experiment: override the dispatch byte only in this control."""
    t = fw.StillTuning(rtos)
    for x in FLAGS:
        t.e.w8(t.info + x, 1)
    records = []
    t.e.watch[DISPATCH] = lambda em: em.w8(t.shooting_info + RECORD_INPUT, code)
    t.e.watch[SELECT] = lambda em: records.append(em.read(em.r32(em.reg("r0") + 0x34), 32))
    out = t.make(MODE)
    require(not out.asserts and len(records) == 1, "direct control")
    return (records[0], out.gamma_curve.tobytes(),
            b"".join(out.channel_curves[k].tobytes() for k in "rgby"), out.info[WINDOW])


def live_series(rtos, sequence, references, stage):
    """Run the Liveview constructor and virtual Make. Observe the change flag."""
    case = RawCase(rtos)
    t, e = case.t, case.e
    live = e.alloc(0x84D4)
    e.call(0x5312BF64, live)
    vtable = e.r32(live)
    require(vtable == 0x53A768A8 and e.r32(vtable + 28) == 0x5312B8BC, "Liveview methods")
    e.call(e.r32(vtable + 8), live, 0)
    e.w32(live + fw.TONE_TAG_BUFFER, e.alloc(0x4000))
    e.w8(t.info + fw.INFO_STAGE, stage)
    if stage == 0:
        # Synthetic auxiliary input used by 0x5310b6e8 in the zero-stage path.
        e.w32(0x547BB198, e.alloc(0x1000))
        e.w8(e.r32(0x547BB198), 1)
    changes, codes, selected, outputs = [], [], [], []

    def at_dispatch(em):
        codes.append(em.r8(case.code))
        changes.append(em.r8(live + REFRESH))

    def at_record(em):
        record = em.read(em.r32(em.reg("r0") + 0x34), 32)
        selected.append([ref[0] for ref in references].index(record) + 1)

    e.watch[DISPATCH] = at_dispatch
    e.watch[SELECT] = at_record
    for index in sequence:
        case.prepare(index)
        if stage == 0:
            e.u.mem_write(t.shooting_info, e.read(case.block, 0x4ED0))
        e.call(e.r32(vtable + 28), live, t.info)
        require(not e.asserts and not e.bad_access, "Liveview Make")
        gamma = e.r32(live + fw.GAMMA_OBJECT)
        outputs.append(e.read(gamma + 0x2A08, 2048))
    require(codes == [5, 5, 6, 7, 5] and changes == [1, 0, 1, 1, 1], "change detection")
    require(selected == (sequence if stage else [1]*5), "Liveview selection")
    if stage:
        require(outputs == [references[i-1][2] for i in sequence], "Liveview RGBY")
    else:
        require(len(set(outputs)) == 1, "zero-stage control")
    return {"stage": stage, "codes": codes, "observed_0x1b2": changes, "record_matches": selected,
            "distinct_rgby": len(set(outputs)), "rgby_sha256": sha256(b"".join(outputs)).hexdigest()}


def replay(rtos):
    prior = json.loads((ROOT / "analysis/cross-presets.json").read_text(encoding="utf-8"))["records"]
    rows, blocks, references = [], [], []
    for index, old in enumerate(prior, 1):
        test = RawCase(rtos)
        data, code, result = test.apply(index)
        ref = direct(rtos, index + 1)
        require(code == 5 and result == ref, f"raw vs direct {index}")
        signature = sha256(result[2]).hexdigest()
        require(signature == old["rgby_sha256"] and old["input"] == index + 1, "previous sweep")
        require(data[0x2669:0x266E] == bytes([1, 6, *old["rgb_indices"]]), "settings")
        blocks.append(data)
        references.append(ref)
        rows.append({"index": index, "dispatch": code, "direct_control": index + 1,
                     "rgb_indices": old["rgb_indices"], "rgby_sha256": signature,
                     "register_window_sha256": sha256(result[3]).hexdigest()})
    require(len(rows) == 3 and len(set(x[2] for x in references)) == 3, "distinct presets")

    # Deliberately permute the saved data so a hard-coded 4->1 etc. would fail.
    restored = []
    for index in range(4, 8):
        test = RawCase(rtos)
        e = test.e
        for j, source in enumerate((2, 0, 1)):
            e.u.mem_write(SLOT_BASE + 20*j, slot_bytes(blocks[source]))
        e.u.mem_write(test.original, blocks[1])
        expected = (2, 0, 1, 1)[index - 4]
        data, code, result = test.apply(index)
        require(slot_bytes(data) == slot_bytes(blocks[expected]), "restored slot data")
        require(code == 5 and result == references[expected], "restored curves")
        restored.append(expected + 1)

    # Change the original while holding all three slot contents constant.
    test = RawCase(rtos)
    for j, source in enumerate((2, 0, 1)):
        test.e.u.mem_write(SLOT_BASE + 20*j, slot_bytes(blocks[source]))
    test.e.u.mem_write(test.original, blocks[0])
    _, code, output = test.apply(7)
    require(code == 5 and output == references[0], "shot override")

    sequence = [1, 1, 2, 3, 1]
    series = []
    for refresh in (False, True):
        test = RawCase(rtos)
        codes, observed = [], []
        for index in sequence:
            _, code, result = test.apply(index, refresh)
            codes.append(code)
            observed.append([r[2] for r in references].index(result[2]) + 1)
        require(codes == [5, 5, 6, 7, 5], "change sequence")
        require(observed == (sequence if refresh else [1] * 5), "refresh control")
        series.append({"object_0x1b2": int(refresh), "codes": codes, "matching_preset": observed})

    test = RawCase(rtos)
    _, shuffle, _ = test.apply(0)
    require(shuffle == 1, "shuffle")
    test = RawCase(rtos)
    test.e.w8(RAW_MODEL + 0x15E, 0xAA)
    test.e.call(SET_TYPE, RAW_MODEL, ROW - 1, 1)
    require(test.e.r8(RAW_MODEL + 0x15E) == 0xAA and not test.e.asserts, "inactive row")
    return {
        "rtos_sha256": fw.RTOS_SHA256, "handler": hex(PANEL_HANDLER), "setter": hex(SET_TYPE),
        "model_row": ROW, "still_mode": MODE, "shuffle_dispatch": shuffle, "presets": rows,
        "matched_preset_rgby_values": len(rows) * 1024, "matched_register_bytes": sum(len(r[3]) for r in references),
        "slot_and_shot_matches_4_to_7": restored, "changed_shot_match_7": 1,
        "input_sequence": sequence, "series": series,
        "inactive_row_ignored": True,
        "liveview": [live_series(rtos, sequence, references, stage) for stage in (0, 1)],
        "scope": "Synthetic panel, model, slot and original data. Stop before panel refresh. Separate still and Liveview Make calls. Stage 0 uses a synthetic auxiliary byte. No physical buttons, durable writes, LCD, ISP or JPEG.",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    evidence = replay(fw.load_rtos(args.decoded))
    if args.compare:
        require(evidence == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(evidence, indent=2))
