"""Replay the K-3 III 2.20 AE snapshot -> PAF map path without a camera.

Call verify(decoded, maps=(person, bird)) with optional 56x56 byte maps.
The snapshot read pointer is supplied explicitly. This does not exercise the
property bank swap, live task scheduling, the DSP model, or a lens motor.
"""

from hashlib import sha256
from struct import pack

import k3iii_tuning_emulator as fw


def _require(ok, label):
    if not ok:
        raise ValueError(f"DL/PAF check failed: {label}")


def verify(decoded: bytes, *, maps=None, after_selection=None, fallback=None) -> dict:
    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    _require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)

    def stop(cpu):
        cpu.u.reg_write(cpu._reg.UC_ARM_REG_PC, fw.STOP)

    # Read-side property snapshot, synchronisation and factory shims.
    factory, common, access, data = (e.alloc(n) for n in (32, 0x600, 32, 0x2200))
    e.w32(factory, common)
    e.w32(common + 0x518, access)
    e.w32(access, data)
    e.stubs.update({0x52EAACF4: factory, 0x530F1A68: 0, 0x530F1BBC: 0})

    # Supply the AE link instance and buffers. Use the ARM resets/getters.
    ae, link, obj = e.alloc(0x8000), e.alloc(0x200), e.alloc(0x1000)
    e.w32(0x545F6D80, 1)
    e.w32(0x545F6D88, link)
    for k, offset in enumerate((0x48, 0x68)):
        for i in range(8):
            e.w32(link + offset + 4 * i, e.alloc(0xC48))
        e.call((0x52D03D2C, 0x52D03DE0)[k], link, limit=60000)
        dest = e.call((0x52D03D78, 0x52D03E2C)[k], link, 0, limit=1000)
        e.w32(ae + 0x4AC + 4 * k, dest)
    e.watch[0x52CD1624] = stop
    e.call(0x52CD15D4, obj, limit=1000)
    _require(
        e.r32(0x545F6658) == link
        and e.reg("r0") == 1
        and e.read(e.reg("r1"), 21) == b"m_AeLinkInfoAccessor\0"
        and e.read(e.reg("r2"), 30) == b"src/PafOperationAlgorithm.cpp\0",
        "PAF binding",
    )

    x = list(e.read(0x5389B160, 19))
    y = list(e.read(0x5388F978, 11))
    samples = [56 * v + u for v in y for u in x]
    _require(len(set(samples)) == 209 and max(x + y) < 56 and samples[104] == 28 * 56 + 28, "grid")
    for i in range(209):
        _require(int.from_bytes(e.read(0x5388F9B0 + 224 * i, 32), "little") == (1 << i), "bit table")

    # Staggered frames. The first one places high scores off-grid as well.
    p, b = bytearray([99] * 3136), bytearray([98] * 3136)
    for i, pos in enumerate(samples):
        p[pos], b[pos] = (50, 51, 0)[i % 3], (50, 51, 75, 76)[i % 4]
    p[samples[104]], b[samples[104]] = 51, 76
    frames = [(bytes(p), bytes(b)), (bytes(3136), bytes(b)), (bytes(3136), bytes(3136))]

    def spot(bit, score):
        layer = bytearray(3136)
        layer[samples[bit]] = score
        return bytes(layer)

    frames += [(spot(104, 51), spot(100, 76)), (spot(104, 50), spot(100, 76)), (spot(104, 50), spot(100, 75))]
    if maps is not None:
        _require(len(maps) == 2 and all(len(v) == 3136 for v in maps), "input map lengths")
        frames.append(tuple(bytes(v) for v in maps))
    tick = 27000
    stamps = [tick * 1000 * (i + 1) for i in range(len(frames))]
    # Mode inputs, other AE link stream and unrelated converter. Stop after
    # PAF drains the two queues, before the rest of the frame pipeline.
    e.stubs.update(
        {
            0x52CAAC70: 0,
            0x52C793E4: 1,
            0x52CAAD24: 2,
            0x52C7936C: 0,
            0x52D03C04: 0,
            0x52D03CFC: 0,
            0x52CE44F4: 0,
        }
    )
    e.w8(obj + 0xF3, 1)
    for index in (0x54523064, 0x54523062):
        e.w8(index, 7)
    e.watch[0x52CD6148] = stop
    for i, (stamp, pair) in enumerate(zip(stamps, frames)):
        for offset, block in zip((0x51C, 0x115C), pair):
            e.u.mem_write(data + offset, block)
        e.w32(ae + 0x4A8, stamp)
        e.w8(ae + 0x4A4, 1)
        e.call(0x52D8DA54, ae, 0x04310001, 0, limit=60000)
        _require(e.r8(ae + 0x4A4) == 0, "AE completion")
        for k, payload in enumerate(pair):
            addr = e.r32(link + (0x48, 0x68)[k] + 4 * i)
            _require(
                e.r8(link + 0xCA + k) == i + 1 and e.read(addr, 0xC48) == pack("<II", stamp, 1) + payload,
                "AE link record",
            )
        if i == 2 or i == len(frames) - 1:
            e.call(0x52CD60E4, obj, limit=150000)
    for i, (stamp, pair) in enumerate(zip(stamps, frames)):
        for base, payload in zip((0x545F0414, 0x545E88B0), pair):
            _require(e.read(base + 0xC48 * i, 0xC48) == pack("<II", stamp, 1) + payload, "PAF record")
    timer, meta = e.alloc(0x30), e.alloc(0x100)
    e.w32(timer + 12, timer)
    e.w32(timer + 8, 0xFFFFFFFF)
    e.stubs[0x53102CE8] = timer

    def replay(frame, delta):
        out = e.alloc(0x500)
        # Equal raw timestamps take the timer wrap branch. One tick gives age 0.
        e.w32(meta + 8, stamps[frame] + (delta * tick or 1))
        e.w32(out + 0x398, 0xFFFFFFFF)
        e.w32(out + 0x3E8, 0xFFFFFFFF)
        e.call(0x52CE4DC0, obj, out, meta, limit=200000)
        return out, check_masks(out, frame, delta)

    def check_masks(out, frame, delta):
        for age in (0x398, 0x3E8):
            _require(e.r32(out + age) == abs(delta), f"distance {delta} {e.r32(out + age)}")
        active = []
        for k, threshold, offset in ((0, 50, 0x378), (1, 75, 0x3A0), (1, 50, 0x3C8)):
            values = frames[frame][k]
            expected = sum(1 << i for i, pos in enumerate(samples) if values[pos] > threshold)
            mask = int.from_bytes(e.read(out + offset, 32), "little")
            if abs(delta) > 350:
                expected = 0
            _require(mask == expected, f"frame={frame} delta={delta} mask={offset:#x}")
            active.append(mask.bit_count())
        _require([e.r8(out + v) for v in (0x374, 0x39C, 0x3C0)] == [int(n > 0) for n in active], "mask flags")
        return active

    result = {
        "x": x,
        "y": y,
        "active_order": ["person_gt50", "bird_gt75", "bird_gt50"],
        "synthetic_active": [replay(i, 0)[1] for i in range(3)],
    }
    if maps is not None:
        result["external_maps"] = {
            "sha256": [sha256(v).hexdigest() for v in frames[-1]],
            "active": replay(-1, 0)[1],
        }
    # At 0x52ce7aa8 the caller supplies the mask block in r1. It later
    # passes it in r2 at 0x52ce7c08 with candidate id from this+0x1c5.
    table = e.read(0x5389B090, 207)
    _require(len(set(table)) == 101 and max(table) < 209 and table[12] == 104, "PAF mapping")

    def state(out, candidate):
        e.w32(obj + 0x1E8, 0)
        e.call(0x52CE6AE8, obj, candidate, out, limit=5000)
        return e.r32(obj + 0x1E8)

    for frame in range(3):
        out, _ = replay(frame, 0)
        for candidate, bit in enumerate(table):
            pos = samples[bit]
            expected = 1 if frames[frame][0][pos] > 50 else 4 if frames[frame][1][pos] > 75 else 0
            _require(state(out, candidate) == expected, f"candidate {candidate}")
        _require(state(out, 207) == 0, "candidate sentinel")
    result["grid_counts_by_row"] = [
        "".join(str(table.count(i)) for i in range(j, j + 19)) for j in range(0, 209, 19)
    ]
    _require(max(map(table.count, table)) < 10, "single digit grid counts")
    result["candidate_ids"] = len(table)
    result["unique_grid_bits"] = len(set(table))
    result["center_state"] = {}
    for delta in (-351, -350, -150, 0, 150, 151, 350, 351):
        states = [state(replay(frame, delta)[0], 12) for frame in range(2)]
        _require(states == ([1, 4] if abs(delta) <= 150 else [0, 0]), f"center {delta}")
        result["center_state"][str(delta)] = states

    # The caller at 0x52ce7cf8 passes obj+0x1c5 and the same mask block.
    # Supply identical service results, leaving ARM candidate lookup/ranking
    # intact. 0x52caac88=101 exits the subsequent optional refinement.
    e.stubs.update(
        {0x52CA78CC: 1, 0x52CA9808: 1, 0x52CA7A84: 0, 0x52CA9CD4: 0, 0x52CAA160: 10, 0x52CAAC88: 101}
    )

    def select(frame):
        out, _ = replay(frame, 0)
        record = e.alloc(0x100)
        e.w8(obj + 0x1C5, 208)
        e.w8(obj + 0x1C6, 208)
        e.call(0x52CE0F54, obj, obj + 0x1C5, record, out, limit=600000)
        return [e.r8(obj + 0x1C5), e.r8(obj + 0x1C6)]

    result["selection"] = {
        "empty": select(2),
        "p104_51_b100_76": select(3),
        "p104_50_b100_76": select(4),
        "p104_50_b100_75": select(5),
    }
    e.stubs[0x52CA78CC] = 0
    result["selection"]["p104_51_b100_76_disabled"] = select(3)
    _require(
        list(result["selection"].values()) == [[208, 208], [12, 26], [10, 38], [10, 38], [208, 208]],
        "PAF selected candidate pairs",
    )
    _require([table[i] for i in (12, 26, 10, 38)] == [104, 104, 100, 100], "selected bits")
    # Execute 0x52ce76e8 from entry to return, including both calls and
    # post-selection checks. Mode 0 is the service return, not a UI label.
    # Use zero time correction and no fallback candidate. The false check
    # at 0x52ca9cd4 used by select() above would discard a provisional pair
    # at 0x52ce7d28. Exercise both outcomes explicitly.
    e.w8(0x545F6671, 1)
    e.w8(0x54523066, 208)
    e.w8(0x54523061, 0)
    e.w32(0x545E278C, e.alloc(0x100))
    report = e.alloc(0x300)
    e.stubs.update(
        {
            0x52CAAD24: 0,
            0x52CAACC4: 12,
            0x52CAAAF0: 0,
            0x52CA9678: 0,
            0x52CC1FFC: 0,
            0x52CA9D1C: 1,
            0x52CA9E0C: 0,
            0x52CA6E1C: report,
            0x52CAAA60: 0,
            0x52CC39C4: 0,
            0x52CAA0C0: 0,
        }
    )

    def run_caller(frame, enabled, accept=True):
        caller_obj = e.alloc(0x1000)
        e.stubs[0x52CA78CC] = int(enabled)
        e.stubs[0x52CA9CD4] = int(accept)
        e.stubs[0x52CAAD0C] = stamps[frame] + 1
        e.u.mem_write(caller_obj + 0x1C5, bytes([208, 208]))
        e.u.mem_write(report, bytes(0x300))
        trace, provisional = [], []
        e.watch[0x52CE4DC0] = lambda cpu: trace.append((cpu.reg("lr"), cpu.reg("r1")))
        e.watch[0x52CE0F54] = lambda cpu: trace.append((cpu.reg("lr"), cpu.reg("r3")))
        e.watch[0x52CE7CFC] = lambda cpu: provisional.extend(cpu.read(caller_obj + 0x1C5, 2))
        returned = e.call(0x52CE76E8, caller_obj, limit=600000)
        _require(len(trace) == 2 and len(provisional) == 2, "mode 0 caller path")
        out = trace[0][1]
        _require(trace == [(0x52CE7AAC, out), (0x52CE7CFC, out)], "shared stack mask block")
        active = check_masks(out, frame, 0)
        pair = list(e.read(caller_obj + 0x1C5, 2))
        _require(returned == pair[0] and list(e.read(report + 0x26A, 2)) == pair, "PAF return and record")
        return {"active": active, "provisional": provisional, "pair": pair, "returned": returned}

    result["mode0_caller"] = {}
    cases = ((2, True), (3, True), (4, True), (5, True), (3, False))
    for label, (frame, enabled) in zip(result["selection"], cases):
        observed = run_caller(frame, enabled)
        _require(result["selection"][label] == observed["provisional"] == observed["pair"], "mode 0 pair")
        result["mode0_caller"][label] = observed
    rejected = run_caller(3, True, False)
    _require(rejected["provisional"] == [12, 26] and rejected["pair"] == [208, 208], "post-selection gate")
    result["mode0_caller"]["p104_51_b100_76_rejected"] = rejected
    # This second series starts at the caller, with the same AE/PAF buffers.
    # The earlier monitors apply only inside run_caller.
    for pc in (0x52CE4DC0, 0x52CE0F54, 0x52CE7CFC):
        del e.watch[pc]
    # Use the real per-candidate accessors and a synthetic record bank.
    for a in (0x52CA78CC, 0x52CA9CD4, 0x52CAA160):
        del e.stubs[a]
    for address, label in ((0x53888B78, b"IsExeAfOperation"), (0x53888770, b"IsReliabilityOkStore"),
                           (0x53889034, b"GetSignDefocusStore")):
        _require(e.read(address, len(label)+1) == label + b"\0", "PAF accessor label")
    _require([table[i] for i in (12, 26, 40)] == [104, 104, 104], "shared centre")
    # Stream 1 is bank + 0x28 + 4*id. Slot 2 reads the reliability byte
    # at 0x371+2*0x244, and the signed value at 0xa08+2*0x24.
    bank = e.alloc(0x700)
    e.w32(0x545E3D88, bank)
    records = [e.alloc(0xB00) for _ in range(207)]
    for i, rec in enumerate(records):
        e.w32(bank + 0x28 + 4*i, rec)
        e.w8(rec + 4, 1)
        e.w8(rec + 0x7F9, 1)
        e.w32(rec + 0xA50, 10)
    summary, flow, filters, acc = (e.alloc(0x100) for _ in range(4))
    e.w32(bank + 0x6A0, summary)
    e.w32(bank + 0x6A8, flow)
    e.w32(bank + 0x6B0, acc)
    e.w32(0x545F6660, flow)
    e.w32(flow + 0x18, filters)
    e.w32(filters + 8, bank)
    e.w32(acc + 0x2C, bank)
    obj2 = e.alloc(0x1000)
    e.w32(0x545E1F24, obj2)
    # Fix history and service flags, and use a unit scale (256/256).
    # No lens, real unit calibration, or AF mode identification is assumed.
    e.stubs.update({0x52CAADF0: 0, 0x52CDD454: 0, 0x52CD9684: 0, 0x52CDD440: 0,
                    0x52CDD3F0: 256, 0x52CD96D8: 0})
    # Enter just before the real call to 0x52ce76e8. Supply the caller's
    # local frame and register state. Stop after 0x52ca6e94 stores the ID.
    fr = e.alloc(0x400) + 0x380

    def enter(cpu):
        cpu.u.reg_write(cpu._reg.UC_ARM_REG_R4, 0x545E3D88)
        cpu.u.reg_write(cpu._reg.UC_ARM_REG_R5, obj2)
        cpu.u.reg_write(cpu._reg.UC_ARM_REG_R11, fr)

    e.watch[0x52CC2D00] = enter
    e.watch[0x52CC2D80] = stop

    def signed(v):
        return v - (1 << 32) if v & (1 << 31) else v

    evidence = {}
    lookups = []
    e.watch[0x52CAA160] = lambda c: lookups.append((c.reg("lr"), c.reg("r1"), c.reg("r2"), c.reg("r3")))

    def follow(label, frame, expected, value):
        e.stubs[0x52CAAD0C] = stamps[frame] + 1
        e.u.mem_write(obj2, bytes(0x1000))
        e.u.mem_write(obj2 + 0x1C5, bytes([208, 208]))
        e.u.mem_write(report, bytes(0x300))
        e.w8(summary + 0xD, 255)
        e.w8(flow + 0x35, 255)
        e.w8(fr - 0x35, 255)
        e.w32(fr - 0x34, 123456)
        lookups.clear()
        e.call(0x52CC2D00, limit=650000)
        first = expected[0]
        actual = list(e.read(report + 0x26A, 2))
        _require(actual == expected, label + " pair")
        _require(first == e.r8(fr - 0x35) == e.r8(summary + 0xD), label + " saved ID")
        _require(e.r8(flow + 0x35) == (first if first != 208 else 255), label + " history ID")
        reads = [item[1:] for item in lookups if item[0] == 0x52CC2D38]
        _require(reads == ([(first, 1, 2)] if first != 208 else []), label + " selected read")
        _require(signed(e.r32(fr - 0x34)) == signed(e.reg("r7")) == value, label + " defocus")
        evidence[label] = {"pair": actual, "saved": e.r8(summary + 0xD),
                           "signed_value": signed(e.reg("r7")), "selected_reads": len(reads)}

    follow("empty", 2, [208, 208], 0)
    follow("both", 3, [12, 26], 10)
    follow("bird", 4, [10, 38], 10)
    for field, name, expected in (
        (0x7F9, "reliability", ([26, 40], [40, 12], [208, 208])),
        (4, "execution", ([26, 40], [40, 208], [10, 38])),
    ):
        # Disable the same three IDs cumulatively, restoring them between sweeps.
        for n, i in enumerate((12, 26, 40)):
            e.w8(records[i] + field, 0)
            follow(f"{name}_off_{n+1}", 3, expected[n], 0 if expected[n][0] == 208 else 10)
        for i in (12, 26, 40):
            e.w8(records[i] + field, 1)
    for i, delta in ((12, 70), (10, 30)):
        e.w32(records[i] + 0xA50, delta)
    follow("distinct_both", 3, [12, 26], 70)
    follow("distinct_bird", 4, [10, 38], 30)
    for rec in records:
        e.w32(rec + 0xA50, (-70) & 0xFFFFFFFF)
    follow("negative_both", 3, [12, 26], -70)
    follow("negative_bird", 4, [10, 38], -70)
    result["handoff"] = {
        "start": "0x52cc2d00", "stop_before": "0x52cc2d80",
        "stream": 1, "slot": 2, "record_fields": {"execution": "0x4", "reliability": "0x7f9",
                                                  "signed_defocus": "0xa50"},
        "disabled_in_order": [12, 26, 40], "grid_index": 104, "cases": evidence,
        "scope": "Synthetic candidate records, no history, fixed scale and flags. Original ARM "
                 "accessors, selection and consumer slice. No hardware units or final motor action.",
    }
    if fallback is not None:
        _require(after_selection is None, "Use a fresh replay for the fallback sequence")
        result["fallback"] = fallback(e, records, obj2, stamps, fr, report, summary, flow, lookups)
    if after_selection is not None:
        result["history"] = after_selection(e, bank, records, flow, filters, acc, obj2, stamps, fr, report, stop)
    _require(not e.asserts and not e.bad_access, "asserts or memory")
    return result
