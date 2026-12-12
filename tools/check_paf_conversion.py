"""Join two PAF interpolations to the signed defocus result in K-3 III 2.20.

Run the wrapper, then the separate record publisher and reader. The fixture
selects a short correction path, supplies the temperature snapshot and bypasses
only its synchronization calls. No lens, sensor or physical units assumed.
"""

from hashlib import sha256
from itertools import pairwise
from struct import pack, unpack

import k3iii_tuning_emulator as fw


def _require(ok, label):
    if not ok:
        raise ValueError(f"PAF conversion check failed: {label}")


def _signed(x):
    return x - (1 << 32) if x >= 1 << 31 else x


def _trunc(num, den):
    return (-1 if num < 0 else 1) * (abs(num) // den)


def _model(left, right, power):
    """Independent reference for ramps with at most one central perturbation."""

    def cost(k, length):
        return sum(abs(left[i + max(0, -k)] - right[i + max(0, k)]) ** power for i in range(length))

    # Compare the untrimmed overlap at neighbouring integer shifts, keeping
    # zero in a tie. For the tested signals the relevant minimum is within 1.
    pos = min((0, -1, 1), key=lambda k: cost(k, len(left) - abs(k)))
    n = len(left) - abs(pos) - 1
    lo, mid, hi = (cost(k, n) for k in (pos - 1, pos, pos + 1))
    divisor = max(lo, hi) - mid if power == 1 else lo + hi - 2 * mid
    fraction = _trunc(128 * (lo - hi), divisor)
    return (lo, mid, hi, pos), fraction


def _fallback(left, right):
    """In these controls the SAD centre is zero and SSD has moved to -1."""

    def raw(k):
        return sum((a - b) ** 2 for a, b in zip(left[k:], right))

    # The SSD retry compares untrimmed costs before rebalancing their lengths.
    triple = (raw(2), raw(1), raw(0), -1)
    return triple if triple[0] < triple[1] else None


def _metric(left, right, fraction, allowance):
    """SAD after resampling for these negative fractions around zero."""
    mix = [((256 + fraction) * b - fraction * prev) // 256 for b, prev in zip(right[1:-1], right[:-2])]
    central = sum(abs(a - b) for a, b in zip(left[1:-1], mix))
    den = sum(abs(a - b) for v in (left, right) for a, b in pairwise(v[1:-1])) // 2
    return 64 * max(0, central - allowance) // den


def verify(decoded: bytes) -> dict:
    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    _require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    label = b"GetPredictorCorrectTemperatureData\0"
    _require(e.read(0x538888B8, len(label)) == label, "temperature accessor")

    def links(obj, pairs):
        for offset, value in pairs.items():
            e.w32(obj + offset, value)

    def half(addr):
        return unpack("<h", e.read(addr, 2))[0]

    bank, rec, proc = e.alloc(0x700), e.alloc(0xC00), e.alloc(0x1000)
    corr, cfg, df = e.alloc(0x11000), e.alloc(0x3000), e.alloc(0x100)
    contrast, pred, joint = e.alloc(0x2000), e.alloc(0x3000), e.alloc(0x2000)
    ctl, temp = e.alloc(0x500), e.alloc(0x2000)
    e.w32(0x545E3D88, bank)
    links(bank, {0x28 + 4 * 12: rec, 0x6B4: e.alloc(0x100)})
    links(proc, {8: contrast, 0x10: corr, 0x18: df, 0x1C: joint, 0x20: bank, 0x24: pred})
    e.w8(proc + 0x35, 12)
    e.w8(proc + 0x3D, 1)
    links(df, {4: cfg, 8: proc})
    e.w8(df + 12, 1)
    e.w32(cfg + 0x58, e.alloc(0x6000))
    links(
        joint,
        {
            8: cfg,
            0xC: temp,
            0x10: contrast,
            0x14: ctl,
            0x18: corr,
            0x1C: e.alloc(0x300),
            0x20: df,
            0x24: pred,
            0x28: bank,
            0x2C: proc,
        },
    )
    links(pred, {8: corr, 0x10: proc})
    links(contrast, {4: corr, 8: cfg, 0xC: proc})
    links(
        corr,
        {
            4: contrast,
            8: ctl,
            0xC: e.alloc(0x400),
            0x10: cfg,
            0x18: proc,
            0x1C: e.alloc(0x100),
            0x7FC: 17,
            0x7F8: 3,
        },
    )
    # Early return after the first two terms, with the first term disabled.
    e.w8(ctl + 0xA, 1)
    e.w8(joint + 0x46, 1)
    common, access, data = e.alloc(0x1000), e.alloc(0x100), e.alloc(0x2400)
    e.w32(temp + 0x24, common)
    e.w32(common + 0x518, access)
    e.w32(access, data)
    e.stubs.update({0x530F1A68: 0, 0x530F1BBC: 0})
    trace = []
    for address, register in (
        (0x52CC95D0, "r0"),
        (0x52CDE788, "r0"),
        (0x52CDE840, "r0"),
        (0x52CDDF14, "r0"),
        (0x52CDE7CC, "r0"),
        (0x52CDE7E4, "r1"),
    ):
        e.watch[address] = lambda c, r=register, a=address: trace.append((a, _signed(c.reg(r))))

    def run(bias=64, spike=0, t=25, op=0, scale=256, step=256, coeff=(39, -73, 55, 65), allowance=None):
        left = [1000 + step * i for i in range(-1, 18)]
        right = [x + bias for x in left]
        right[9] += spike
        sad, q1 = _model(left[1:-1], right[1:-1], 1)
        ssd, q2 = _model(left[1:-1], right[1:-1], 2)
        retry = _fallback(left[1:-1], right[1:-1]) if allowance is not None else None
        pos = 256 * sad[3] + q1 if retry else 256 * ssd[3] + q2
        branch = 0x52CDE788 if retry else 0x52CDE840
        # Inputs are exactly representable, with the product rounded to
        # binary32 before conversion to an integer in the original code.
        temp10 = int(10 * t)
        slope = coeff[int(temp10 >= 250)]
        if op != 3:
            slope = _trunc(slope, 2)
        correction = _trunc(abs(temp10 - 250) * slope, 320)
        shift = pos + correction
        divisor = 512 if op == 3 else 256
        mag = (abs(shift) * scale + divisor // 2) // divisor
        expected = -mag if shift < 0 else mag

        a, b = e.alloc(0x300) + 64, e.alloc(0x300) + 64
        e.u.mem_write(a, pack("<19H", *left))
        e.u.mem_write(b, pack("<19H", *right))
        e.u.mem_write(data + 0x60, pack("<f", t))
        e.u.mem_write(rec + 0x24, pack("<4h", *coeff))
        e.u.mem_write(rec + 0x10, pack("<H", scale))
        e.call(0x52CA7D64, bank, op, 12, 1, limit=1000)
        e.w32(corr + 0x7F8, 3 if allowance is None else allowance)
        e.w32(df + 0x10, 0x12345678)
        trace.clear()
        e.call(0x52CDE650, joint, a, b, 19, limit=500000)
        _require(e.r8(corr + 0x25) == int(bool(retry)), "interpolation selector")
        _require(unpack("<IIIh", e.read(corr + 0x34, 14)) == sad, "absolute costs")
        _require(unpack("<IIIh", e.read(corr + 0x44, 14)) == (retry or ssd), "squared costs")
        if allowance is not None:
            metric = _metric(left, right, q1, allowance)
            _require(half(corr + 0x10C) == metric, "resampled SAD metric")
            _require(e.r8(corr + 0x107) == int(metric > 32), "conversion stop")
            if metric > 32:
                _require(
                    trace == [(0x52CC95D0, q1)] and e.r32(df + 0x10) == 0x12345678,
                    "no conversion and no defocus overwrite",
                )
                return [spike, allowance, metric, int(bool(retry)), None]
        _require(
            trace
            == [
                (0x52CC95D0, q1),
                (branch, pos),
                (0x52CDDF14, temp10),
                (0x52CDE7CC, correction),
                (0x52CDE7E4, shift),
            ],
            "ARM intermediates",
        )
        _require(
            (half(joint + 0x42), half(joint + 0x5A), half(joint + 0x40)) == (pos, correction, shift),
            "position fields",
        )
        _require(_signed(e.r32(df + 0x10)) == expected, "signed conversion")

        # Poison the destination between cases to exclude stale readback.
        e.w32(rec + 0xA08 + 2 * 0x24, 0x77777777)
        e.call(0x52CDAE2C, proc, 0, limit=200000)
        readback = _signed(e.call(0x52CAA160, bank, 12, 1, 2, limit=2000))
        _require(readback == expected, "slot 2")
        if allowance is not None:
            return [spike, allowance, metric, int(bool(retry)), readback]
        return [q1, ssd[3], pos, correction, readback]

    perturb = [[v, *run(spike=v)] for v in (0, 320, -320, 1016, 1017)]
    temps = [15, 25, 35]
    matrix = [[run(t=t, op=op)[-1] for t in temps] for op in (0, 3)]
    extra = 0
    for op in (0, 1, 2, 3):
        for bias, step in ((197, 256), (-197, 256), (33, 224), (-33, 224), (0, 256)):
            for t in (12.75, 25.0, 38.25):
                run(bias=bias, step=step, t=t, op=op, scale=128, coeff=(-63, 55, -200, 312))
                extra += 1
    boundary = [
        run(spike=v, allowance=n)
        for v, n in ((4728, 750), (4729, 750), (4800, 3), (4800, 501), (4800, 502), (4800, 750))
    ]
    _require(not e.bad_access and not e.asserts, "execution")
    return {
        "cases": len(perturb) + 2 * len(temps) + extra + len(boundary),
        "slot2_readbacks": len(perturb) + 2 * len(temps) + extra + sum(r[-1] is not None for r in boundary),
        "spike_allowance_metric_sad_flag_slot2": boundary,
        "spike_sad_fraction_ssd_center_position_correction_slot2": perturb,
        "temperature_inputs": temps,
        "slot2_types_0_3": matrix,
    }
