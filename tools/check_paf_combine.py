"""Exercise the other defocus branch, separate from mode 0's rolling history.

Use the real 0x52cd21f4 with synthetic records for both streams. First test fixed thresholds,
then run the original 0x52cbbbcc with supplied state and property records. Signed test inputs are small.
"""

from hashlib import sha256
from itertools import product
from struct import pack


def require(ok, label):
    if not ok:
        raise ValueError("PAF combination: " + label)


def half(x):
    return (1 if x >= 0 else -1) * (abs(x) // 2)


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    bank, service, settings, obj, slot, value, first, second = (
        e.alloc(n) for n in (0x700, 0x200, 0x200, 0x100, 4, 4, 0xB00, 0xB00)
    )
    e.w32(0x545E3D88, bank)
    e.w32(0x545F0410, service)
    e.w32(service + 0x10, settings)
    e.w32(bank + 0x28 + 4 * 12, first)
    e.w32(bank + 0x364 + 4 * 12, second)
    e.w32(settings + 0xA4, 1)
    e.w8(0x54523066, 12)
    e.w8(slot, 12)
    trace = []
    e.watch[0x52CD2140] = lambda c: trace.append("streams")
    e.watch[0x52CD2058] = lambda c: trace.append("stored")

    def threshold(c):
        require((c.reg("r1"), c.reg("r2")) == (1, 12), "threshold arguments")
        trace.append("threshold")
        return limit

    e.stubs[0x52CBBBCC] = threshold

    def step(x):
        trace.clear()
        e.w32(value, x & 0xFFFFFFFF)
        e.call(0x52CD21F4, obj, slot, value, limit=10000)
        require(e.r8(slot) == 12, "candidate")
        return tuple(
            int.from_bytes(e.read(addr, 4), "little", signed=True)
            for addr in (value, obj + 16)
        )

    points = (
        -65,
        -52,
        -51,
        -27,
        -26,
        -25,
        -8,
        -7,
        -1,
        0,
        1,
        7,
        8,
        25,
        26,
        27,
        51,
        52,
        65,
    )
    combinations = holds = 0
    for limit in (0, 7):
        for a, b in product(points, repeat=2):
            e.w8(settings + 0x24, 0)
            e.w32(second + 0xA50, b & 0xFFFFFFFF)
            y = (
                half(a + b)
                if abs(a) > limit and max(abs(a), abs(b)) <= 51 and a * b < 0
                else a
            )
            require(
                step(a) == (y, y) and trace == ["streams", "threshold", "stored"],
                f"stream pair {a} {b}",
            )
            combinations += 1
            e.w8(settings + 0x24, 1)
            for bypass in (0, 1):
                e.w8(settings + 0x25, bypass)
                e.w32(obj + 16, a & 0xFFFFFFFF)
                calls = ["stored"]
                if abs(a - b) > 51:
                    expected = a if abs(a) < abs(b) else b
                elif bypass:
                    expected = b
                else:
                    calls.append("threshold")
                    if abs(b) <= limit:
                        expected = b
                    elif a * b < 0:
                        expected = half(a + b)
                    else:
                        expected = a if abs(a) < abs(b) else b
                observed = step(b)
                require(
                    observed == (expected, a) and trace == calls,
                    f"stored value {a} {b} {observed} {trace}",
                )
                holds += 1
    # Check a four-call sequence, preserving the first stored result.
    limit = 7
    e.w8(settings + 0x24, 0)
    e.w8(settings + 0x25, 0)
    e.w32(second + 0xA50, (-15) & 0xFFFFFFFF)
    sample = [step(40)]
    e.w8(settings + 0x24, 1)
    sample.append(step(-13))
    sample.append(step(-39))
    sample.append(step(-40))
    require(
        sample == [(12, 12), (0, 12), (-13, 12), (12, 12)], "signed boundary sequence"
    )
    e.w8(settings + 0x24, 0)
    e.w8(first + 0x7F8, 1)
    high = step(40)
    require(high == (40, 0) and not trace, "high contrast reset")
    require(not e.asserts and not e.bad_access, "emulator status")
    del e.stubs[0x52CBBBCC]
    e.stubs.update({0x530F1A68: 0, 0x530F1BBC: 0})
    params, lens, opts, state, aux, area, common, access, data, info = (
        e.alloc(n)
        for n in (0x200, 0x2200, 0x2000, 0x200, 0x200, 0x100, 0x600, 32, 0x2200, 0x5400)
    )
    e.w32(0x545E278C, params)
    for offset, ptr in (
        (4, lens),
        (8, opts),
        (12, state),
        (0x14, aux),
        (0x1C, bank),
        (0x24, service),
    ):
        e.w32(params + offset, ptr)
    e.w32(service + 0x40 + 4 * e.r8(0x538F356C + 12), area)
    e.w32(opts + 0x24, common)
    e.w32(common + 0x518, access)
    e.w32(access, data)
    e.w32(lens + 0x58, info)
    e.w8(first + 0x7F8, 0)
    e.w8(settings + 0x24, 0)
    e.w32(second + 0xA50, (-15) & 0xFFFFFFFF)
    # Trace the existing debug print once to verify the option name.
    e.w32(0x545C6E64, 1)
    original = e.call(0x52C78D10, limit=100)
    e.w8(original + 0xFC0, 1)
    observed = []
    e.stubs[0x530FCD50] = lambda c: observed.append((c.reg("r0"), c.reg("r1"))) or 0
    e.watch[0x52553CEC] = lambda c: c.u.reg_write(c._reg.UC_ARM_REG_PC, fw.STOP)
    e.call(0x52553CD8, limit=200)
    label = b"imageSensorPintClear:"
    require(
        observed == [(0x53884D08, 1)] and e.read(observed[0][0], len(label)) == label,
        "option name",
    )
    del e.stubs[0x530FCD50]
    del e.watch[0x52553CEC]
    # Keep the adjustment and cap paths inactive. Read the synthetic
    # property via the usual accessor, with only lock/unlock replaced.
    matrix = []
    normal = [8, 8, 10, 12, 15, 17]
    for field, index in (
        (0, 3),
        (0x41, 3),
        (0xFBE, 3),
        (0x249, 3),
        (0xC4FC0, 1),
        (1, None),
    ):
        e.w32(lens + 0x198C, field)
        for prop in (0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 5.75, 9.0):
            e.u.mem_write(data + 0x1DD0, pack("<f", prop))
            k = index if index is not None else min(int(prop), 5)
            for clear in (0, 1):
                e.w8(opts + 0xFC0, clear)
                limit = 8 if clear else normal[k]
                v = e.call(0x52CBBBCC, params, 1, 12, limit=90000)
                require(
                    (e.r8(params + 0x32), e.r8(params + 0x30), v)
                    == (k, normal[k], limit),
                    "computed threshold",
                )
                direct = step(limit)
                above = step(limit + 1)
                y = half(limit + 1 - 15)
                require(
                    direct == (limit, limit) and above == (y, y), "generated boundary"
                )
                matrix.append([field, prop, clear, v])
    threshold_cases = []
    e.w32(lens + 0x198C, 0)
    for clear in (0, 1):
        e.w8(opts + 0xFC0, clear)
        threshold_cases.append([step(9)[0], step(12)[0], step(13)[0]])
    require(threshold_cases == [[9, 12, -1], [-3, -1, -1]], "clear example")
    require(not e.asserts and not e.bad_access, "execution")
    generated = {
        "index_thresholds": normal,
        "combinations": len(matrix),
        "boundary_pairs": len(matrix),
        "option": "imageSensorPintClear",
        "values_off_on": threshold_cases,
        "scope": "Synthetic +0x198c field and +0x1dd0 float. State +0x6c=0, extra adjustments inactive. Only lock and unlock replaced for the original threshold and combination.",
    }
    return {
        "computed": generated,
        "entry": "0x52cd21f4",
        "combine": "0x52cd2140",
        "stored": "0x52cd2058",
        "threshold_stub": "0x52cbbbcc",
        "thresholds": [0, 7],
        "grid": list(points),
        "stream_cases": combinations,
        "stored_cases": holds,
        "example_output_and_store": sample,
        "high_contrast": high,
        "scope": "Internal mode 1, candidate 12, slot 2, controlled threshold and synthetic records. Not mapped to a menu or motor.",
    }
