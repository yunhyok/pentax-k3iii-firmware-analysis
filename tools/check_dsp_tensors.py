"""K-3 III 2.20 DSP data tables. No device I/O or exported arrays.

Shape interpretations are hypotheses constrained by layout and arithmetic.
The numerical checks do not execute the DSP or establish a trained model.
"""
from hashlib import sha256
from struct import unpack_from

import numpy as np

DECODED_SHA256 = "7ff301d585ef7adcd620a15575faa39b4227cc5a27eaa8d754efe50f667a30f9"
DSP_SHA256 = "961913b5f80bce8f825b9745228a24dec72709ad4514d55b3708629427790298"
DSP = 0x186996C
RTOS = 0x1C19C
BASE = 0x52500000
SHORT_VA, LONG_VA = 0x539D7D08, 0x53932548
SHORT, LONG, END = 0x2C6C70, 0x2EDEB0, 0x3935F0
PLANES = 3 * 56 * 56


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def stats(array):
    # Integer sums and sums of squares are deterministic across NumPy versions.
    x = array.astype(np.int64)
    return {"shape": list(x.shape), "nonzero": int(np.count_nonzero(x)),
            "sum": int(x.sum()), "sum_squares": int((x * x).sum()),
            "sha256": digest(array.tobytes())}


def coefficients(data, pos, width):
    return np.frombuffer(data, "<i2", 64 * width * 9, pos).reshape(64, width, 3, 3)


def verify_prefix(t):
    # 27 opposite-sign pairs span every one of 3 x 3 x 3 coordinates.
    a = t.reshape(64, 27).astype(np.int32)
    singles = np.count_nonzero(a, axis=1) == 1
    require(int(singles.sum()) == 54, "input one-tap count")
    entries = a[singles]
    require(np.all(entries[::2] == -entries[1::2]), "input sign pairs")
    require(np.all(np.count_nonzero(entries[::2], axis=0) == 1), "input coverage")
    require(np.all(entries[::2].sum(axis=1) == 1 << 12), "input magnitude")
    counts = np.count_nonzero(a[~singles], axis=1)
    require(sorted(counts.tolist()) == [2] * 4 + [3] * 4 + [9] * 2, "multi-tap rows")
    return {"opposite_pairs": 27, "coordinates_covered": 27,
            "multi_tap_rows": {"2": 4, "3": 4, "9": 2}}


def verify(decoded: bytes) -> dict:
    """Return only hashes, aggregate statistics and independently checked shapes."""
    require(digest(decoded) == DECODED_SHA256, "expected K-3 III 2.20 decoded.bin")
    require(unpack_from("<8sHHI", decoded, DSP - 16) ==
            (b"DSP".ljust(8, b"\0"), 4, 2, 0x400000), "DSP header")
    dsp = decoded[DSP:DSP + 0x400000]
    require(digest(dsp) == DSP_SHA256, "DSP digest")
    rtos = decoded[RTOS:RTOS + 25483200]
    small, large = SHORT_VA - BASE, LONG_VA - BASE
    matched = dsp[SHORT:LONG]
    require(rtos[small:small + len(matched)] == matched, "shared RTOS and DSP data")
    require(rtos[small + len(matched)] != dsp[LONG], "shared run end")
    planes = matched[:PLANES]
    require(planes == dsp[LONG:LONG + PLANES] and decoded.count(planes) == 3,
            "three copies of the plane prefix")
    require(rtos[large:large + PLANES] != planes, "distinct second RTOS prefix")
    plane_stats = {"shape_candidate_u8": [3, 56, 56], "bytes": PLANES,
                   "dsp_both_and_rtos_short_sha256": digest(planes),
                   "rtos_long_sha256": digest(rtos[large:large + PLANES])}
    pos = SHORT + PLANES
    dense = []
    for width in (3, 64, 64):
        t = coefficients(dsp, pos, width)
        dense.append({"dsp_offset": hex(pos), **stats(t)})
        pos += t.nbytes
    require(pos == LONG, "short block partition")

    # The second RTOS table has the same candidate dimensions but different
    # numbers. In both long blocks 64 short values follow each kernel bank.
    pos = LONG + PLANES
    banks, rebuilt = [], 0
    for index, width in enumerate((3, 64, 64, 64, 128, 128, 128)):
        rpos = large + pos - LONG
        t = coefficients(dsp, pos, width)
        other = coefficients(rtos, rpos, width)
        after = np.frombuffer(dsp, "<i2", 64, pos + t.nbytes)
        other_after = np.frombuffer(rtos, "<i2", 64, rpos + t.nbytes)
        require(not after.any(), "DSP trailing vector")
        require(np.count_nonzero(other) * 100 > other.size * 99, "RTOS dense bank")
        require(np.max(np.abs(other_after.astype(np.int32))) <= 32, "RTOS trailing vector")
        row = {"dsp_offset": hex(pos), "rtos_va": hex(BASE + rpos),
               "dsp": stats(t), "rtos": stats(other),
               "dsp_zero_trailer_bytes": after.nbytes, "rtos_trailer": stats(other_after)}
        if not index:
            row["input_checks"] = verify_prefix(t)
        else:
            # Recompute every position from the bank index. No input values
            # participate in construction of the reference tensors.
            expected = np.zeros_like(t)
            r = np.arange(64)
            split = 64 if width == 64 else (index - 3) * 16
            c = r + 64 * (r >= split)
            expected[r, c, 1, 1] = 1 << 12
            require(np.array_equal(t, expected), "centre-tap reconstruction")
            row["split_row"] = split
            row["matched_elements"] = t.size
            rebuilt += t.size
        banks.append(row)
        pos += t.nbytes + after.nbytes
    require(pos == 0x393470, "long bank boundary")
    out = np.frombuffer(dsp, "<i2", 3 * 64, pos).reshape(3, 64)
    alt = np.frombuffer(rtos, "<i2", 3 * 64, large + pos - LONG).reshape(3, 64)
    require(np.all(out[0] == out[0, 0]) and not np.any(out[1] * out[2].astype(np.int32))
            and np.all(out[1] + out[2] == 2 * out[0]), "final complementary rows")
    require(pos + out.nbytes == END and large + END - LONG + 128 == small,
            "end of candidate long tables")
    return {
        "offsets": "DSP payload relative, ends exclusive. RTOS addresses use base 0x52500000.",
        "region": {"start": hex(SHORT), "end": hex(END), "bytes": END - SHORT,
                   "sha256": digest(dsp[SHORT:END])},
        "plane_prefixes": plane_stats,
        "short": {"start": hex(SHORT), "end": hex(LONG), "rtos_va": hex(SHORT_VA),
                  "identical_bytes": len(matched), "shared_sha256": digest(matched),
                  "s16le_candidates": dense},
        "long": {"start": hex(LONG), "end": hex(END), "rtos_va": hex(LONG_VA),
                 "bytes_each": END - LONG, "gap_to_short_rtos_bytes": 128,
                 "dsp_sha256": digest(dsp[LONG:END]),
                 "rtos_sha256": digest(rtos[large:large + END - LONG]),
                 "s16le_candidates": banks,
                 "rule": "Banks 1..6, row r: centre tap 2^12 at column r + 64*(r >= split_row), all others zero.",
                 "matched_elements": rebuilt, "matched_nonzero": 6 * 64,
                 "final_candidate": {"dsp_offset": hex(pos), "dsp": stats(out), "rtos": stats(alt)}},
        "limits": "Shape-compatible layouts, matched copies and mathematical checks only. "
                  "No inference execution, channel labels, training provenance or camera feature established.",
    }
