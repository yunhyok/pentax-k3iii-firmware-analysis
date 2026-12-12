"""Compare the three K-3 III Cross Processing preset records to K-3 II.

Synthetic selector input at the dispatch boundary. Neither the camera UI
nor the preceding shooting-info writer is part of the test.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from check_cross_processing import FLAGS, LUT_POINTERS, SELECT, require, transform
from k3iii_color_engine import Engine
import k3iii_tuning_emulator as fw


DISPATCH = 0x53126D64
RECORD_INPUT = 0x3AB04
II_REFERENCE = "28f1359e14fd17a1cffe9a3241d275417ab8cd03"
II_DIGEST = "a885b98c013e04053a439a6b239fcf92c50471e1284a62b52fe4316894f78e2c"


def ii_format(curve):
    """Serialize a curve and its K-3 II expansion for that repo's digest only.

    The K-3 III hardware register encoding is different. The signed product in
    the K-3 II four-lane interpolation fits 16 bits on the curves tested here.
    """
    expanded = []
    for a, b in zip(curve, curve[1:] + curve[-1:]):
        for lane in range(4):
            delta = (b - a) * lane
            require(-32768 <= delta <= 32767, "outside comparison domain")
            expanded.append(max(0, min(16384, a + (delta >> 2))))
    expanded.extend(curve[-1:] * 256)
    return struct.pack("<1536H", *curve, *expanded)


def replay(rtos):
    engine = Engine.load()
    ptrs = fw.read_table(rtos, LUT_POINTERS, 3, "I")
    tables = [fw.read_table(rtos, ptr, 256, "H") for ptr in ptrs]
    digest = sha256()
    results = []
    for code in (2, 3, 4):
        tuning = fw.StillTuning(rtos)
        e = tuning.e
        for offset in FLAGS:
            e.w8(tuning.info + offset, 1)
        records = []

        def supply(em):
            em.w8(tuning.shooting_info + RECORD_INPUT, code)

        def observe(em):
            base = em.reg("r0")
            record = em.r32(base + 0x34)
            mode, sat, hue, key, contrast = struct.unpack("<5H", em.read(record, 10))
            records.append({"input": code, "offset": hex(record - base), "mode": mode,
                            "key": key - 4, "contrast": contrast - 4,
                            "rgb_indices": list(em.read(record + 0x1C, 3))})

        e.watch[DISPATCH] = supply
        e.watch[SELECT] = observe
        output = tuning.make(fw.MODES["cross-processing"])
        require(not output.asserts and len(records) == 1, "preset path")
        row = records[0]
        require(row["mode"] == fw.MODES["muted"], "base mode")
        common = output.gamma_curve.tolist()
        require(common == engine.gamma("muted", key=row["key"], contrast=row["contrast"]), "base curve")
        curves = [output.channel_curves[k].tolist() for k in "rgby"]
        require(curves == transform(common, [tables[j] for j in row["rgb_indices"]]), "channel curves")
        row["rgby_at_32"] = [c[32] for c in curves]
        row["rgby_sha256"] = sha256(b"".join(struct.pack("<256H", *c) for c in curves)).hexdigest()
        results.append(row)
        # K-3 II evidence includes the enabled case and then its bypass control.
        for c in curves + [common] * 4:
            digest.update(ii_format(c))
    require(digest.hexdigest() == II_DIGEST, "K-3 II reference mismatch")
    return {"rtos_sha256": fw.RTOS_SHA256, "dispatch": hex(DISPATCH), "input_offset": hex(RECORD_INPUT),
            "records": results, "k3ii_commit": II_REFERENCE, "k3ii_format_sha256": digest.hexdigest(),
            "rgby_samples": len(results) * 4 * 256, "common_samples": len(results) * 256,
            "scope": "Injected dispatch byte, default sRGB. K-3 II expansion used for comparison only. No inference about UI, ISP pixels or JPEG."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    record = replay(fw.load_rtos(args.decoded))
    if args.compare:
        require(record == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(record, indent=2))
