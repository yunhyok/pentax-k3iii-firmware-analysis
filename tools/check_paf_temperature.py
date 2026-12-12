"""Relate all initialized AF coefficient records to signed position correction.

The two input temperatures and operation flags are synthetic. Only aggregates
are returned. Does not require a connected camera or export calibration data.
"""

from collections import Counter, defaultdict
from hashlib import sha256
from struct import pack, unpack


def require(ok, label):
    if not ok:
        raise ValueError("AF temperature: " + label)


def trunc(x, divisor):
    return (-1 if x < 0 else 1) * (abs(x) // divisor)


def verify(decoded):
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    bank, proc, joint, ctl, temp, data, common, access = (
        e.alloc(n) for n in (0x800, 0x500, 0x500, 0x200, 0x2000, 0x200, 0x1000, 0x200)
    )
    e.w32(0x545E3D88, bank)
    e.w32(joint + 0x2C, proc)
    e.w32(joint + 0x14, ctl)
    e.w32(joint + 0x0C, temp)
    e.w32(proc + 0x20, bank)
    e.w32(temp + 0x24, common)
    e.w32(common + 0x518, access)
    e.w32(access, data)
    e.stubs.update({0x530F1A68: 0, 0x530F1BBC: 0})
    flags = [ctl + 10, ctl + 11, joint + 0x4D, temp + 0xFC0, joint + 0x49]
    output = defaultdict(list)
    records = set()
    counts = Counter()
    cases = 0
    masks = (0, 1, 2, 4, 8, 16, 17, 31)
    for i in range(207):
        rec = e.alloc(0xC00)
        e.w32(bank + 0x28 + i * 4, rec)
        e.call(0x52CD8038, rec, i, limit=80000)
        init = e.r32(e.r32(rec) + 12)
        require(
            init == 0x52CD7FAC and e.call(init, rec, limit=400) == 1, "candidate setup"
        )
        table = e.read(0x5388DC3C + 8 * i, 8)
        require(table == e.read(rec + 0x24, 8), "coefficient source")
        coeff = unpack("<4h", table)
        # Exercise all flag combinations for one representative of each
        # distinct row and the single-flag controls for every other record.
        trials = range(32) if coeff not in records else masks
        records.add(coeff)
        horizontal = e.call(0x52CA6040, 0, i, limit=300)
        fast = e.call(0x52CA5FF4, 0, i, limit=300)
        group = "F2.8" if fast else "horizontal" if horizontal else "vertical"
        counts[group] += 1
        e.w8(proc + 0x35, i)
        for operation in (0, 3):
            e.call(0x52CA7D64, bank, operation, i, 1, limit=1000)
            for reading in (15, 25, 35):
                e.u.mem_write(data + 0x60, pack("<f", reading))
                j = int(reading >= 25)
                for mask in trials:
                    for bit, address in enumerate(flags):
                        e.w8(address, (mask >> bit) & 1)
                    slope = (0 if mask & 16 else coeff[j]) + (
                        0 if mask & 15 else coeff[j + 2]
                    )
                    if operation != 3:
                        slope = trunc(slope, 2)
                    expected = trunc(abs(reading * 10 - 250) * slope, 320)
                    e.u.mem_write(joint + 0x5A, pack("<h", 12345))
                    raw = e.call(0x52CDDE34, joint, limit=3000)
                    actual = unpack("<h", e.read(joint + 0x5A, 2))[0]
                    require(
                        actual == expected and raw == expected & 0xFFFFFFFF,
                        f"correction {i}, {mask}, {operation}, {reading}, {expected}, {actual}",
                    )
                    if operation == 3 and mask in (0, 1, 16, 17) and reading != 25:
                        output[group, mask, reading].append(actual)
                    cases += 1
    require(not e.bad_access and not e.asserts, "emulator state")
    ranges = []
    for group in ("horizontal", "F2.8", "vertical"):
        for mask in (0, 1, 16, 17):
            v, w = (output[group, mask, t] for t in (15, 35))
            require(len(v) == len(w) == counts[group], "coverage")
            ranges.append([group, mask, min(v), max(v), min(w), max(w)])
    return {
        "entry": "0x52cdde34",
        "table": "0x5388dc3c",
        "counts": dict(counts),
        "distinct_rows": len(records),
        "cases": cases,
        "operations": [0, 3],
        "inputs": [15, 25, 35],
        "masks": list(masks),
        "masks_per_distinct_row": 32,
        "mask_order": ["ctl+10", "ctl+11", "joint+0x4d", "temp+0xfc0", "joint+0x49"],
        "range_columns": [
            "group",
            "mask",
            "low_min",
            "low_max",
            "high_min",
            "high_max",
        ],
        "type3_ranges": ranges,
        "scope": "Original coefficients, synthetic controls and temperature. Position units only.",
    }
