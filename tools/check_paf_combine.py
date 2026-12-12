"""Exercise the other defocus branch, separate from mode 0's rolling history.

Use the real 0x52cd21f4 with synthetic records for both streams. Only the
threshold returned by 0x52cbbbcc is supplied. Signed test inputs are small.
"""

from hashlib import sha256
from itertools import product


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
    return {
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
