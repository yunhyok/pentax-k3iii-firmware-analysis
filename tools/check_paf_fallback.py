"""K-3 III 2.20: follow the original map caller through its fallback.

Called by check_dl_af in a separate emulator from the history sequence.
Use the same synthetic snapshot frames, signed accessor and unit scale.
Only area 12 is supplied to the alternate ranker. The optional retry mode
is off. The test stops before the history update, well before motor control.
"""

from struct import pack


def require(ok, label):
    if not ok:
        raise ValueError("PAF fallback: " + label)


def verify(e, records, obj, stamps, fr, report, summary, flow, lookups):
    # Undo the provisional-only test doubles, including the stub ranker.
    for pc in (0x52CC39C4, 0x52CA9808, 0x52CA7A84, 0x52CA9678, 0x52CC1FFC, 0x52CA9D1C):
        del e.stubs[pc]
    e.stubs[0x52CAAD60] = 1
    order, opts = e.alloc(0x100), e.alloc(0x1000)
    e.u.mem_write(order, pack("<HH", 12, 102))
    e.w32(0x54522FBC + 4 * 12, order)
    e.w32(0x545E2790, opts)
    e.w8(0x54523060, 0)
    e.w8(0x54523061, 0)
    e.w8(0x545F6672, 1)
    e.w8(0x545F6674, 1)
    values = {12: 70, 26: 30, 10: 20, 38: 10}
    for i, rec in enumerate(records):
        e.w32(rec + 0xA50, values.get(i, 10))
        e.w8(rec + 0x2EC, int(i in values))
        e.w8(rec + 0x895, 1)
        e.w8(rec + 0x7F8, 1)
    e.w8(records[26] + 0x7F9, 0)
    events = []

    def show(pc, c):
        if pc == 0x52CE7CFC:
            events.append(("provisional", list(c.read(obj + 0x1C5, 2))))
        if pc == 0x52CE7CCC:
            events.append(("ranked", list(c.read(c.reg("r11") - 0x468, 3))))
        if pc == 0x52CE7BB4:
            events.append(("chosen", list(c.read(obj + 0x1C5, 2))))

    for pc in (0x52CE7CFC, 0x52CE7CCC, 0x52CE7BB4):
        e.watch[pc] = lambda c, pc=pc: show(pc, c)
    rows = []
    # Reuse identical records for the two adjacent map thresholds.
    for frame, lp in ((2, 1), (3, 1), (3, 0), (4, 1)):
        for only, disable in ((0, 0), (1, 0), (1, 1)):
            events.clear()
            lookups.clear()
            e.w8(opts + 0xFBF, only)
            e.w8(opts + 0xFBE, disable)
            e.w8(records[12] + 0x895, lp)
            e.stubs[0x52CAAD0C] = stamps[frame] + 1
            e.u.mem_write(obj, bytes(0x1000))
            e.u.mem_write(obj + 0x1C5, bytes([208, 208]))
            e.u.mem_write(report, bytes(0x300))
            e.w8(summary + 0xD, 255)
            e.w8(flow + 0x35, 255)
            e.w8(fr - 0x35, 255)
            e.w32(fr - 0x34, 123456)
            e.call(0x52CC2D00, limit=900000)
            provisional = {2: [208, 208], 3: [12, 26], 4: [10, 38]}[frame]
            want = [("provisional", provisional)]
            ranked = None
            chosen = provisional
            if frame == 2 or not lp:
                ranked = (
                    [12, 208, 208]
                    if disable
                    else [26, 12, 208]
                    if only
                    else [12, 26, 208]
                )
                want.append(("ranked", ranked))
                chosen = [ranked[0], 208]
            want.append(("chosen", chosen))
            require(events == want, f"trace {frame}, {lp}, {only}, {disable}: {events}")
            first = chosen[0]
            require(chosen == list(e.read(report + 0x26A, 2)), "report pair")
            require(
                first == e.r8(fr - 0x35) == e.r8(summary + 0xD) == e.r8(flow + 0x35),
                "recorded ID",
            )
            require(
                [item[1:] for item in lookups if item[0] == 0x52CC2D38]
                == [(first, 1, 2)],
                "consumer read",
            )
            require(e.r32(fr - 0x34) == e.reg("r7") == values[first], "signed output")
            rows.append(
                {
                    "frame": frame,
                    "lpf12": lp,
                    "f28Only": only,
                    "f28Disable": disable,
                    "provisional": events[0][1],
                    "ranked": ranked,
                    "report": events[-1][1],
                    "value": e.reg("r7"),
                }
            )
    return {
        "start": "0x52cc2d00",
        "stop_before": "0x52cc2d80",
        "fallback_return": "0x52ce7ccc",
        "inputs": {"2": "empty", "3": "person 51 bird 76", "4": "person 50 bird 76"},
        "cases": rows,
        "scope": "Synthetic records, unit scale, history off, mode 0, flags and clock supplied. Alternate search restricted to area 12, retry control 0x54523061=0. No final lens movement inferred.",
    }
