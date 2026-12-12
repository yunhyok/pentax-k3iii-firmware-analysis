"""Reproduce one K-3 III 2.20 PAF shift search using synthetic uint16 signals.

Enter 0x52cccd30 and return normally. Watchpoints only observe. No stubs of
measurement, correlation or selection functions. Exercise the zero-margin,
operation-type 0 path. No claim about actual sensor samples, focus units,
or how every post-search adjustment is calculated.
"""

from hashlib import sha256
from struct import pack, unpack

import k3iii_tuning_emulator as fw


def _require(ok, what):
    if not ok:
        raise ValueError(f"PAF cost check failed: {what}")


def verify(decoded: bytes) -> dict:
    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    _require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    bank, rec, proc = e.alloc(0x700), e.alloc(0xC00), e.alloc(0x1000)
    e.w32(bank + 0x28 + 4 * 12, rec)
    e.w32(proc + 0x20, bank)
    e.w8(proc + 0x35, 12)
    e.w32(bank + 0x6B4, e.alloc(0x40))

    def triplet(c, address):
        return unpack("<IIIh", c.read(address, 14))

    def costs(a, b):
        diffs = [abs(x - y) for x, y in zip(a, b)]
        return sum(diffs), sum(x * x for x in diffs)

    def align(a, b, d):
        width = len(a) - abs(d)
        return a[max(-d, 0) : max(-d, 0) + width], b[max(d, 0) : max(d, 0) + width]

    def one(left, right, target, radius=5):
        # On this branch the two source arrays are also used for contrast.
        corr = e.alloc(0x11000)
        contrast = e.alloc(0x2000)
        controls = e.alloc(256)
        config = e.alloc(256)
        e.w32(corr + 4, contrast)
        e.w32(corr + 8, controls)
        e.w32(corr + 0xC, e.alloc(0x100))
        e.w32(corr + 0x10, config)
        e.w32(corr + 0x18, proc)
        e.w32(corr + 0x1C, e.alloc(0x100))
        e.w32(contrast + 4, corr)
        e.w32(contrast + 8, config)
        e.w32(contrast + 0xC, proc)
        e.w32(corr + 0xB4, radius << 16)
        e.w32(corr + 0x7FC, len(left))
        e.w32(corr + 0x7F8, 3)
        vectors = [e.alloc(0x180), e.alloc(0x180)]
        for a, signal in zip(vectors, (left, right)):
            e.u.mem_write(a, pack("<" + "H" * len(signal), *signal))

        visits = []
        proposals = []
        reliability = []

        def visit(c):
            d = c.reg("r6") & 65535
            d = d - 65536 if d >= 32768 else d
            visits.append((d, c.reg("r3"), c.reg("r10")))

        def metric_input(c):
            reliability.append((triplet(c, c.reg("r1")), c.reg("r3")))

        e.watch[0x52CCD1A0] = visit
        e.watch[0x52CCD41C] = lambda c: proposals.append(triplet(c, c.reg("r5")))
        e.watch[0x52CC9BEC] = metric_input
        e.call(0x52CCCD30, corr, *vectors, len(left), limit=500000)
        expected_order = [0] + [sign * d for d in range(1, radius + 1) for sign in (1, -1)]
        _require([v[0] for v in visits] == expected_order[: len(visits)], f"shift order {visits}")
        observed = {}
        for d, sad, ssd in visits:
            _require((sad, ssd) == costs(*align(left, right, d)), "raw SAD and SSD")
            observed[d] = sad
        if target is None:
            _require(
                not proposals
                and not reliability
                and not e.r8(corr + 0x105)
                and len(visits) == len(expected_order),
                "flat control",
            )
            return {"visits": len(visits), "proposals": 0}

        raw = tuple(observed[target + j] for j in (-1, 0, 1))
        _require(proposals == [(*raw, target)], "first three-point proposal")
        _require(raw[1] <= min(raw[0], raw[2]) and len(set(raw)) > 1, "local minimum")
        a, b = align(left, right, target)
        # Cross-align the two length-(n-1) neighbours. In these fixtures
        # the centre matches the rounded-up mean of both same-end trims.
        low = costs(a[1:], b[:-1])
        high = costs(a[:-1], b[1:])
        mid = tuple((m + n + 1) // 2 for m, n in zip(costs(a[1:], b[1:]), costs(a[:-1], b[:-1])))
        output = triplet(e, corr + 0x34)
        squared = triplet(e, corr + 0x44)
        _require(output == (low[0], mid[0], high[0], target), f"stored SAD {output}")
        _require(squared == (low[1], mid[1], high[1], target), f"stored SSD {squared}")
        _require(len(reliability) == 1, "reliability call")
        checked, den = reliability[0]
        da, db = costs(a[1:], a[:-1])[0], costs(b[1:], b[:-1])[0]
        _require(
            unpack("<III", e.read(corr + 0xB8, 12)) == (da, db, den) and den == (da + db) // 2, "contrast"
        )
        # The shift refinement can change the inputs of 0x52cc9bec.
        # Use the traced middle cost, not the stored SAD, for this check.
        base = 3 * len(a) // len(left)
        metric = 64 * max(0, checked[1] - base) // den
        flags = e.read(corr + 0x104, 16)
        _require(
            int.from_bytes(flags[14:16], "little") == base
            and int.from_bytes(flags[8:10], "little") == metric
            and flags[1] == int(metric <= 16),
            "reliability",
        )
        return {
            "shift": target,
            "visits": len(visits),
            "raw_sad": list(raw),
            "stored_sad": list(output[:3]),
            "stored_ssd": list(squared[:3]),
            "reliability_input": list(checked[:3]),
            "den": den,
            "metric": metric,
            "ok": flags[1],
        }

    # Check the three-point decision directly, including ties.
    p = e.alloc(16)
    for i in range(3):
        for j in range(3):
            for k in range(3):
                e.u.mem_write(p, pack("<III", i, j, k))
                keep = j <= i and j <= k and not i == j == k
                _require(e.call(0x52C73678, 0, p, limit=50) == int(not keep), "minimum test")

    a = [100, 250, 340, 470, 510, 638, 847, 909, 1200, 1520, 1831, 2300, 2750, 3440, 3682, 4128]
    ramp = [1000 + 256 * i for i in range(17)]
    result = {
        "minimum_tests": 27,
        "flat": one([100] * 16, [100] * 16, None),
        "same": one(a, a, 0),
        "positive": one(a, [1, 2] + a[:-2], 2),
        "negative": one(a, a[3:] + [5001, 5252, 5400], -3),
        "endpoint": one(a, [111] + a[1:], 0),
        "constant_64": one(ramp, [v + 64 for v in ramp], 0),
        "alternating_64": one(ramp, [v + 64 * (-1) ** i for i, v in enumerate(ramp)], 0),
        "alternating_65": one(ramp, [v + 65 * (-1) ** i for i, v in enumerate(ramp)], 0),
    }
    for n in range(9, 25):
        wave = ([100, 120, 180, 210, 190, 170, 80, 21] * 3)[:n]
        one(wave, wave, 0)
    result["matched_length_range"] = [9, 24]
    for label, expected in (
        ("constant_64", (202, 3, 1, 3)),
        ("alternating_64", (1088, 16, 1, 3)),
        ("alternating_65", (1105, 17, 0, 11)),
    ):
        row = result[label]
        _require(
            (row["reliability_input"][1], row["metric"], row["ok"], row["visits"]) == expected,
            "reliability contrast cases",
        )
    _require(not e.stubs, "measurement stubs")
    _require(not e.asserts and not e.bad_access, "assertions or memory")
    return result
