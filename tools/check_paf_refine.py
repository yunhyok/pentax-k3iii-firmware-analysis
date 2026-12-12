"""K-3 III 2.20: explain a change in PAF cost at fractional shifts.

Synthetic ramps only. Compare observed 0x52cccd30 intermediates to independent
integer arithmetic. Both neighbouring samples are explicit. The zero-margin
control uses the same visible data with the neighbouring memory held at zero.
No assumption about sensor padding or physical focus units.
"""

from hashlib import sha256
from struct import pack, unpack

import k3iii_tuning_emulator as fw


def _require(ok, what):
    if not ok:
        raise ValueError(f"PAF refinement check failed: {what}")


def _signed(x):
    return x - (1 << 32) if x >= 1 << 31 else x


def _fraction(lo, center, hi):
    # Only for local minima and small values (no intermediate overflow).
    if lo == hi:
        return 0
    steps = 128 * abs(lo - hi) // (max(lo, hi) - center)
    return steps if lo > hi else -steps


def _costs(a, b):
    def sad(x, y):
        return sum(abs(u - v) for u, v in zip(x, y))

    return (sad(a[1:], b[:-1]), sad(a, b), sad(a[:-1], b[1:]))


def verify(decoded: bytes) -> dict:
    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    _require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)

    # 0x52c74710 returns the full signed position in 1/256 sample steps.
    # 0x52cddca4 with r2=0 removes the integer part supplied at +0xC.
    arg, tests = e.alloc(16), 0
    for pos in (-3, 0, 2):
        for mid in (0, 17):
            for u in (0, 1, 7, 17, 64):
                for v in (0, 1, 7, 17, 64):
                    costs = (mid + u, mid, mid + v)
                    q = _fraction(*costs)
                    e.u.mem_write(arg, pack("<IIIh", *costs, pos))
                    _require(
                        _signed(e.call(0x52C74710, 0, arg, limit=2000)) == 256 * pos + q, "full position"
                    )
                    _require(_signed(e.call(0x52CDDCA4, 0, arg, 0, limit=2000)) == q, "fraction")
                    tests += 1

    bank, rec, proc = e.alloc(0x700), e.alloc(0xC00), e.alloc(0x1000)
    e.w32(bank + 0x28 + 4 * 12, rec)
    e.w32(proc + 0x20, bank)
    e.w8(proc + 0x35, 12)
    e.w32(bank + 0x6B4, e.alloc(0x40))

    def one(offset, before=0, after=0, *, margin=1, step=256, alternate=False):
        n = 17
        left = [1000 + step * i for i in range(n)]
        right = [v + offset * (-1 if alternate and i % 2 else 1) for i, v in enumerate(left)]
        # Two 19-sample arrays. The active 17 are the same in both controls.
        full_left = [0, *left, 0]
        full_right = [before, *right, after]
        vectors = [e.alloc(0x200) + 64, e.alloc(0x200) + 64]
        for addr, signal in zip(vectors, (full_left, full_right)):
            e.u.mem_write(addr, pack("<19H", *signal))
        e.w8(proc + 0x3D, margin)
        corr = e.alloc(0x11000)
        contrast = e.alloc(0x2000)
        config = e.alloc(0x100)
        e.w32(corr + 4, contrast)
        e.w32(corr + 8, e.alloc(0x100))
        e.w32(corr + 0xC, e.alloc(0x100))
        e.w32(corr + 0x10, config)
        e.w32(corr + 0x18, proc)
        e.w32(corr + 0x1C, e.alloc(0x100))
        e.w32(contrast + 4, corr)
        e.w32(contrast + 8, config)
        e.w32(contrast + 0xC, proc)
        e.w32(corr + 0xB4, 5 << 16)
        e.w32(corr + 0x7FC, n)
        e.w32(corr + 0x7F8, 3)

        # Expected data are computed before the ARM call, only from the
        # synthetic input. For a local minimum at zero the side costs use
        # n-1 samples and the middle averages the two same-end trims.
        raw = _costs(left, right)
        trim = raw[1] - (abs(left[0] - right[0]) + abs(left[-1] - right[-1])) // 2
        adjusted = (raw[0], trim, raw[2])
        q = _fraction(*adjusted)
        direction = 1 if q >= 0 else -1
        mixed = tuple(
            ((256 - abs(q)) * full_right[i] + abs(q) * full_right[i + direction]) // 256
            for i in range(1, n + 1)
        )
        refined = _costs(left, mixed)
        den = sum(sum(abs(s[i] - s[i - 1]) for i in range(1, n)) for s in (left, right)) // 2
        m = 64 * max(0, refined[1] - 3) // den

        def triple(cpu, reg):
            return unpack("<IIIh", cpu.read(cpu.reg(reg), 14))

        # Read-only probes for each step. No computation is stubbed.
        trace = []
        e.watch[0x52CCD41C] = lambda c: trace.append(("raw", triple(c, "r5")))
        e.watch[0x52C74710] = lambda c: trace.append(("trim", triple(c, "r1")))
        e.watch[0x52CC95D0] = lambda c: trace.append(("q", _signed(c.reg("r0"))))
        e.watch[0x52CC96B8] = lambda c: trace.append(
            ("mixed", unpack("<17H", c.read(c.reg("r11") - 0x1B0, 34)))
        )
        e.watch[0x52CC9BEC] = lambda c: trace.append(("check", triple(c, "r1"), c.reg("r3")))
        start = 2 * (1 - margin)
        e.call(0x52CCCD30, corr, vectors[0] + start, vectors[1] + start, n + 2 * margin, limit=500000)
        expected = [
            ("raw", (*raw, 0)),
            ("trim", (*adjusted, 0)),
            ("q", q),
            ("mixed", mixed),
            ("check", (*refined, 0), den),
        ]
        _require(trace == expected, f"trace offset={offset} step={step} margin={margin}")
        _require(unpack("<IIIh", e.read(corr + 0x34, 14)) == (*adjusted, 0), "stored SAD")
        _require(
            unpack("<H", e.read(corr + 0x10C, 2))[0] == m and e.r8(corr + 0x105) == int(m <= 16), "metric"
        )
        return {
            "raw": list(raw),
            "trimmed": list(adjusted),
            "q": q,
            "first": mixed[0],
            "last": mixed[-1],
            "refined": list(refined),
            "metric": m,
            "ok": int(m <= 16),
        }

    base = one(64)
    _require(base == one(64, margin=0), "explicit zero neighbour")
    _require(base["refined"] == [4298, 202, 4096] and base["q"] == -64, "reference")
    # Change only the neighbour used by each direction, then the unused
    # neighbour. The extra samples are part of the 19-sample input.
    _require(one(64, after=3000) == base, "unused right neighbour")
    left_tests = [[v, one(64, before=v)["refined"][1]] for v in (0, 808, 1000, 1600)]
    right_tests = [[v, one(-64, after=v)["refined"][1]] for v in (0, 5288)]
    _require(left_tests == [[0, 202], [808, 0], [1000, 48], [1600, 198]], "left neighbours")
    _require(right_tests == [[0, 1322], [5288, 0]], "right neighbours")
    ties = one(64, alternate=True)
    _require(ties["q"] == 0 and ties["refined"] == ties["raw"], "symmetric costs")
    extra = [one(bias, step=224)["q"] for bias in (33, -33, 64, -64)]
    _require(extra == [-37, 37, -73, 73], "truncation")
    _require(not e.asserts and not e.bad_access and not e.stubs, "execution")
    return {
        "position_tests": tests,
        "constant_64": base,
        "alternating_64": ties,
        "before_cost_plus_64": left_tests,
        "after_cost_minus_64": right_tests,
        "step224_q": extra,
    }
