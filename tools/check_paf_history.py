"""K-3 III 2.20 PAF history, selected-record copies, and predictor scaling.

Called only after check_dl_af validates the RTOS, builds synthetic maps and
checks the candidate accessors. Freshly initialize the bank, use real scale
factors and replay a caller segment. Modes and sensor values are synthetic.
"""

from collections import Counter
from struct import pack, unpack


def _check(ok, message):
    if not ok:
        raise ValueError("PAF history: " + message)


def _truncate(x, scale):
    return (1 if x >= 0 else -1) * (abs(x) // scale)


def predictor(x, sf, kind):
    """Tested range only. The positive divisor comes from the candidate."""
    return max(-32767, min(32767, _truncate(x * (512 if kind == 3 else 256), sf)))


def history(values, x, previous):
    """One update of the four newest-first values. Seed all four if invalid."""
    window = ([x] + values[:3]) if values and previous and abs(x) <= 256 else [x] * 4
    return window, _truncate(sum(window), 4)


def verify(e, bank, records, flow, filters, acc, obj, stamps, fr, report, stop):
    for address, label in (
        (0x53888F24, b"GetSfMagnification"),
        (0x53888E40, b"IsSelectBefore"),
        (0x538891F4, b"GetDefocusAverageData"),
        (0x538892A4, b"SetDefocusAverageData"),
        (0x538892CC, b"GetOperationType"),
        (0x5388927C, b"SetPredictorStore"),
        (0x538887B4, b"CopyPafOperationData"),
        (0x53888B8C, b"ClearDefocusAverageData"),
    ):
        _check(e.read(address, len(label) + 1) == label + b"\0", "label")
    # Remove the five history and scale shims plus the predictor status shim.
    for pc in (0x52CA9808, 0x52CDD454, 0x52CD9684, 0x52CDD440, 0x52CDD3F0, 0x52CD96D8):
        del e.stubs[pc]
    summary = e.alloc(0x2000)
    e.w32(bank + 0x6A0, summary)
    e.w32(filters + 8, flow)
    e.w32(acc + 0x2C, flow)
    e.w32(flow + 0x20, bank)
    mags = []
    for i, rec in enumerate(records):
        e.call(0x52CD8038, rec, i, limit=80000)
        init = e.r32(e.r32(rec) + 12)
        _check(init == 0x52CD7FAC and e.r8(rec + 13) == i, "initialization slot")
        _check(e.call(init, rec, limit=400) == 1, "populate")
        mag = e.call(0x52CA6EBC, bank, i, limit=300)
        _check(
            mag == int.from_bytes(e.read(0x5388E2B4 + 2 * i, 2), "little") > 0, "scale"
        )
        _check(e.read(rec + 0x24, 8) == e.read(0x5388DC3C + i * 8, 8), "group")
        _check(e.read(rec + 0x12, 2) == bytes([e.r8(0x5388E460 + i), 0]), "scalar")
        mags.append(mag)
        e.w8(rec + 4, 1)
        e.w8(rec + 0x2EC, 1)
        e.w8(rec + 0x7F9, 1)
        e.w32(rec + 0xA50, 10)
    del e.watch[0x52CC2D80]
    e.watch[0x52CC2E3C] = stop
    e.watch[0x52CC2E64] = stop
    e.watch[0x52CC3028] = stop

    tests = 0
    values = [-50000, -257, -1, 0, 1, 257, 50000]
    for i, sf in enumerate(mags):
        e.w8(flow + 0x35, i)
        for kind in (0, 3, 7):
            e.call(0x52CA7D64, bank, kind, i, 1, limit=300)
            for x in values:
                scaled = e.call(0x52CDDC30, acc, x, limit=1000)
                _check(scaled == predictor(x, sf, kind) & 0xFFFFFFFF, "predictor")
                tests += 1

    def as_signed(x):
        return unpack("<i", pack("<I", x))[0]

    seen = []
    cleared = []
    for address in (0x52CA7160, 0x52CA9928, 0x52CAA068, 0x52CAA10C, 0x52CA772C):
        e.watch[address] = lambda c, addr=address: seen.append(addr)
    e.watch[0x52CA8E8C] = lambda c: cleared.append((c.reg("r1"), c.reg("r2")))
    windows, counts, rows = {}, {}, []
    masks = {12: 3, 10: 4, 208: 2}
    # Feed each previous ID through the two real ARM paths before selecting
    # again. We schedule the slices and supply the current ID for each test.
    e.watch[0x52CD5BFC] = lambda c: c.u.reg_write(c._reg.UC_ARM_REG_R5, 0x545E3D88)
    e.watch[0x52CD5C10] = stop
    e.w8(summary + 0xD, 208)

    def run(expected, x, kind):
        last = e.r8(summary + 0xD)
        _check(last == (rows[-1][0] if rows else 208), "last saved ID")
        e.call(0x52CD5BFC, limit=60)
        _check(e.r8(0x54523066) == last, "previous ID snapshot")
        for i, rec in enumerate(records):
            e.w8(flow + 0x35, i)
            e.call(0x52CD8F48, flow, limit=500)
            _check(e.r8(rec + 5) == int(last == i), "previous flag")
        prev = int(last == expected and expected != 208)
        frame = masks[expected]
        e.stubs[0x52CAAD0C] = stamps[frame] + 1
        e.u.mem_write(obj, bytes(0x1000))
        e.u.mem_write(obj + 0x1C5, bytes([208, 208]))
        e.u.mem_write(report, bytes(0x300))
        for rec in records:
            e.w32(rec + 0xA50, x & 0xFFFFFFFF)
            e.w8(rec + 0xE, kind)
        seen.clear()
        cleared.clear()
        e.call(0x52CC2D00, limit=950000)
        _check(e.r8(summary + 13) == e.r8(report + 0x26A) == expected, "candidate")
        if expected == 208:
            _check(seen == [0x52CA772C], "summary reset")
            _check(cleared == [(i, 1) for i in range(207)], "clear order")
            _check(
                all(e.read(rec + 0x2C, 17) == bytes(17) for rec in records), "clear all"
            )
            windows.clear()
            counts.clear()
            rows.append([expected, x, prev, kind, 0, 0, 0])
            return
        _check(
            not cleared and seen == [0x52CA7160, 0x52CA9928, 0x52CAA068, 0x52CAA10C],
            "store order",
        )
        window, mean = history(windows.get(expected, []), x, prev)
        windows[expected] = window
        n = min(4, counts.get(expected, 0) + 1) if prev and abs(x) <= 256 else 1
        counts[expected] = n
        value = predictor(mean, mags[expected], kind)
        _check(
            e.read(summary + 0x2C, 17) == pack("<4iB", *window, n), "summary history"
        )
        for i, data in windows.items():
            _check(
                e.read(records[i] + 0x2C, 17) == pack("<4iB", *data, counts[i]),
                "independent history",
            )
        _check(
            mean == as_signed(e.r32(fr - 0x34)) == as_signed(e.r32(summary + 0xA50)),
            "signed mean",
        )
        _check(
            value
            == as_signed(e.reg("r7"))
            == unpack("<h", e.read(summary + 0x2F4, 2))[0],
            "predictor store",
        )
        _check(
            unpack("<H", e.read(summary + 0xA4C, 2))[0] == abs(mean), "magnitude store"
        )
        rows.append([expected, x, prev, kind, n, mean, value])

    for x in (50, 40, 20, -8):
        run(12, x, 3)
    run(10, 80, 3)
    run(12, 15, 3)
    run(12, -21, 0)
    for x in (-20, -256, -257, 256, 257, -50, -52):
        run(12, x, 0)
    run(10, 40, 0)
    # Nonzero sentinel histories on every remaining candidate prevent a
    # skipped record from passing the reset check by already being zero.
    for i, rec in enumerate(records):
        if i not in windows:
            e.u.mem_write(rec + 0x2C, pack("<4iB", i + 1, 2, 3, 4, 4))
    run(208, 0, 0)
    run(12, -11, 0)
    run(10, 30, 0)
    _check(len(mags) == 207 and len(set(mags)) == 18, "scale count")
    return {
        "construct": "0x52cd8038",
        "populate": "0x52cd7fac",
        "sf_table": "0x5388e2b4",
        "sf_histogram": {str(k): n for k, n in sorted(Counter(mags).items())},
        "sf_examples": {str(i): mags[i] for i in (10, 12, 26, 40)},
        "predictor": "0x52cddc30",
        "input_values": values,
        "kinds": [0, 3, 7],
        "predictor_comparisons": tests,
        "filter": "0x52ccf458",
        "caller": "0x52cc2d00",
        "stops": ["0x52cc2e3c", "0x52cc2e64", "0x52cc3028"],
        "clear_call": "0x52cc3014",
        "cleared_nonempty_records": 207,
        "previous_snapshot": "0x52cd5bfc",
        "previous_flag": "0x52cd8f48",
        "flags_checked": 207 * len(rows),
        "columns": [
            "candidate",
            "input",
            "previous",
            "kind",
            "count",
            "mean",
            "predictor",
        ],
        "cases": rows,
        "scope": "Selected-record path in modeled mode 0. ARM slices scheduled separately. Operation type, "
        "scores and sensor values supplied. No physical unit, timing or lens travel inferred.",
    }
