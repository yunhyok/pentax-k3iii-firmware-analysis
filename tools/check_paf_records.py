"""Replay K-3 III 2.20 PAF candidate record writers and readers.

The inputs are synthetic operation masks, correlation flags, scale factors and
signed shifts, not sensor measurements. The emulated ARM paths start at
separate functions. No claim about mode names, lens units or motor behaviour.
"""

from hashlib import sha256

import k3iii_tuning_emulator as fw


def _require(ok, what):
    if not ok:
        raise ValueError(f"PAF record check failed: {what}")


def _signed(value):
    return value - (1 << 32) if value >= 1 << 31 else value


def verify(decoded: bytes) -> dict:
    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    _require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    for address, name in (
        (0x53888CB4, b"EnableExeAfOperation"),
        (0x53888B78, b"IsExeAfOperation"),
        (0x5388889C, b"SetPafCorrelationDataStore"),
        (0x53888F38, b"SetPafDefocusDataStore"),
        (0x538889E4, b"IsHighContrastStore"),
        (0x53888770, b"IsReliabilityOkStore"),
        (0x53888B2C, b"SetSignDefocusStore"),
        (0x53889034, b"GetSignDefocusStore"),
        (0x53888F24, b"GetSfMagnification"),
    ):
        _require(e.read(address, len(name) + 1) == name + b"\0", "accessor label")

    bank = e.alloc(0x700)
    records = [e.alloc(0xC00) for _ in range(207)]
    e.w32(0x545E3D88, bank)
    for i, rec in enumerate(records):
        e.w32(bank + 0x28 + 4 * i, rec)
    obj = e.alloc(0x1000)
    e.w32(0x545E1F24, obj)
    # The caller at 0x52cd6464 runs this before the AE link drain at
    # 0x52cd646c. Fix operation-type configuration and the trailing gate.
    groups = (
        (0, 61, 0x545EF6B8),
        (61, 26, 0x545E2798),
        (87, 48, 0x545E1BF0),
        (135, 62, 0x545EEC28),
        (197, 10, 0x545F6668),
    )
    e.stubs.update({0x52CAAB28: 0, 0x52CAAC94: 0, 0x52CAACA0: 0, 0x52CDC730: 1})
    e.w8(0x54523061, 0)

    def arm_flags(ids, f3=0, fa=0):
        e.w8(obj + 0xF3, f3)
        e.w8(obj + 0xFA, fa)
        for first, n, addr in groups:
            mask = sum(1 << j for j in range(n) if j + first in ids)
            e.u.mem_write(addr, mask.to_bytes(8, "little"))
        written = []
        e.watch[0x52CA7884] = lambda c: written.append((c.reg("r2"), c.reg("r1"), c.reg("r3")))
        e.call(0x52CD3420, obj, limit=900000)
        expected = set(ids)
        if f3 and not fa:
            expected.difference_update(range(135, 197))
        _require(written == [(i, int(i in expected), 1) for i in range(207)], "execution setters")
        for i, rec in enumerate(records):
            flag = e.call(0x52CA78CC, bank, i, 1, limit=1000)
            _require(flag == e.r8(rec + 4) == int(i in expected), "execution readback")
        return len(expected)

    edges = {i for first, n, _ in groups for i in (first, first + n - 1)}
    counts = [
        arm_flags(edges),
        arm_flags(range(207), 1, 0),
        arm_flags(range(207), 1, 1),
        arm_flags(range(207)),
    ]
    _require(counts == [10, 145, 207, 207], "group controls")
    result = {
        "execution": {
            "group_lengths": [n for _, n, _ in groups],
            "edges": counts[0],
            "all_set_by_f3_fa": dict(zip(("10", "11", "00"), counts[1:])),
        }
    }
    e.stubs.clear()
    del e.watch[0x52CA7884]

    # Assemble synthetic intermediate objects, using actual getters for
    # operation type, per-candidate magnification and configuration.
    proc = e.alloc(0x800)
    corr = e.alloc(0x11000)
    df = e.alloc(0x100)
    contrast = e.alloc(0x2000)
    predictor = e.alloc(0x2000)
    e.w32(proc + 0x08, contrast)
    e.w32(contrast + 0x0C, proc)
    e.w32(proc + 0x10, corr)
    e.w32(proc + 0x18, df)
    e.w32(proc + 0x1C, e.alloc(0x2000))
    e.w32(proc + 0x20, bank)
    e.w32(proc + 0x24, predictor)
    candidate = 12
    rec = records[candidate]
    e.w8(proc + 0x35, candidate)
    config = e.alloc(0x2000)
    e.w32(df + 4, config)
    e.w32(df + 8, proc)
    e.w8(df + 12, 1)
    e.w32(config + 0x58, e.alloc(0x6000))

    def generate(op, scale, shift, high, ok):
        e.u.mem_write(rec + 0x10, scale.to_bytes(2, "little"))
        e.call(0x52CA7D64, bank, op, candidate, 1, limit=1000)
        e.w8(corr + 0x104, int(high))
        e.w8(corr + 0x105, int(ok))
        e.call(0x52CCF93C, df, shift, limit=7000)
        # This branch only, with small shifts and the optional correction off.
        div = 512 if op == 3 else 256
        mag = (abs(shift) * scale + div // 2) // div
        value = -mag if shift < 0 else mag
        _require(
            _signed(e.r32(df + 0x10)) == value and int.from_bytes(e.read(df + 0xE, 2), "little") == mag,
            "defocus scale",
        )
        return value

    def read(slot):
        high = e.call(0x52CA9C8C, bank, candidate, 1, slot, limit=1000)
        ok = e.call(0x52CA9CD4, bank, candidate, 1, slot, limit=1000)
        value = _signed(e.call(0x52CAA160, bank, candidate, 1, slot, limit=1000))
        _require(high == e.r8(rec + 0x370 + 0x244 * slot) and ok == e.r8(rec + 0x371 + 0x244 * slot), "flags")
        _require(value == _signed(e.r32(rec + 0xA08 + 0x24 * slot)), "signed value")
        return [high, ok, value]

    def publish(arg, expected_slots):
        writes = []

        def observe(c):
            _require(c.reg("r0") == bank and c.reg("r2") == candidate and c.reg("r3") == 1, "destination")
            writes.append((c.r32(c.reg("sp")), c.read(c.reg("r1"), 0x360)))

        e.watch[0x52CA9ECC] = observe
        e.call(0x52CDAE2C, proc, arg, limit=200000)
        _require([k for k, _ in writes] == expected_slots, "slot dispatch")
        for k, packet in writes:
            for start, dest, length in (
                (0, 0x50, 16),
                (0x10, 0x80, 0x9C),
                (0xAC, 0x254, 0x4C),
                (0xF8, 0x338, 0x244),
                (0x33C, 0xA04, 0x24),
            ):
                _require(
                    e.read(rec + dest + k * length, length) == packet[start : start + length],
                    "scatter record",
                )
            _require(
                read(k)
                == [packet[0x130], packet[0x131], _signed(int.from_bytes(packet[0x340:0x344], "little"))],
                "record readback",
            )

    scales = []
    for op, scale, shift in ((0, 256, -71), (1, 128, 91), (3, 256, -93), (3, 512, 120), (2, 256, -2)):
        value = generate(op, scale, shift, 0, 1)
        publish(0, [op, 2] if op in (0, 1) else [2])
        _require(read(2) == [0, 1, value], "slot 2 output")
        scales.append([op, scale, shift, value])
    result["type_scale_shift_signed"] = scales

    # Independently exercise the three selectable snapshots inside the
    # correlation and defocus objects. These are upstream of bank slots.
    for i in range(3):
        generate(0, 256, 20 + i, i == 0, i == 1)
        e.call(0x52CCDCB4, corr, i, limit=4000)
        e.call(0x52CCFB24, df, i, limit=1000)
    for i in (2, 0, 1):
        e.call(0x52CCDE8C, corr, i, limit=4000)
        e.call(0x52CCFB3C, df, i, limit=1000)
        _require(e.call(0x52CCE1A4, corr, i) == e.r8(corr + 0x105) == int(i == 1), "snapshot")
        publish(0, [0, 2])
        _require(read(2) == [int(i == 0), int(i == 1), 20 + i], "restored record")
    result["snapshot_roundtrips"] = 3

    # Enter after the window search with a synthetic three-word minimum
    # (mid+32, mid, mid+48) and two independent 9-sample signals. Shift 0.
    # 0x52cc5220 uses the mean of two sums of absolute first differences.
    # 0x52cc9bec computes the flags. Stop after the 30-byte copy to +0x104.
    # This fixture does not infer the triple from the two test signals.
    frame = e.alloc(0x600) + 0x500
    triplet = frame - 0x3E0
    stats = frame - 0x370

    def enter(c):
        for reg, value in ((4, corr), (5, triplet), (8, 9), (11, frame)):
            c.u.reg_write(getattr(c._reg, f"UC_ARM_REG_R{reg}"), value)

    def stop(c):
        c.u.reg_write(c._reg.UC_ARM_REG_PC, fw.STOP)

    e.watch[0x52CCD448] = enter
    e.watch[0x52CCD9A8] = stop
    e.watch[0x52CCD704] = stop
    controls = e.alloc(0x100)
    config2 = e.alloc(0x100)
    e.w32(corr + 4, contrast)
    e.w32(corr + 8, controls)
    e.w32(corr + 0x10, config2)
    e.w32(corr + 0x18, proc)
    e.w32(corr + 0x1C, e.alloc(0x100))
    e.w32(corr + 0x7FC, 9)
    e.w32(contrast + 0x38, 8)
    e.w32(contrast + 8, config2)
    e.w32(contrast + 0x136, 8)
    left, right = e.alloc(64), e.alloc(64)
    e.w32(corr + 0x7F8, 3)

    def check_reliability(op, a, b, strict, mid, den):
        e.u.mem_write(frame - 0x500, bytes(0x500))
        e.u.mem_write(corr + 0x104, bytes([0xFF]) * 30)
        e.w32(frame - 0x43C, op)
        e.call(0x52CA7D64, bank, op, candidate, 1)
        e.w8(controls + 0xA, a)
        e.w8(controls + 0xB, b)
        e.w8(contrast + 0x11, strict)
        for off, value in enumerate((mid + 32, mid, mid + 48)):
            e.w32(triplet + 4 * off, value)
        e.w32(frame - 0x45C, left)
        e.w32(frame - 0x460, right)
        e.w32(frame - 0x438, 9)
        # Equal baselines, one step on each side. Odd sums test truncation.
        left_delta = max(den - 1, 0)
        right_delta = 2 * den + 1 - left_delta
        e.u.mem_write(left + 16, left_delta.to_bytes(2, "little"))
        e.u.mem_write(right + 16, right_delta.to_bytes(2, "little"))
        e.w32(frame - 0x424, 0)
        e.w8(corr + 0x29, 0)
        e.w8(corr + 0x2A, 0)
        e.w8(corr + 0x2B, 0)
        e.w8(e.r32(corr + 0x1C) + 0x37, 1)
        e.call(0x52CCD448, limit=10000)
        _require(e.r32(frame - 0x410) == den and e.r32(contrast + 0x40) == 56, "denominator")
        _require((e.r32(frame - 0x418), e.r32(frame - 0x414)) == (left_delta, right_delta), "step totals")
        metric = int.from_bytes(e.read(stats + 8, 2), "little")
        expected = 64 * max(0, mid - 3) // den if den else 65535
        bound = 8 if strict else (32 if (a or b or op == 6) else 16)
        high, ok = e.r8(stats), e.r8(stats + 1)
        _require(
            metric == expected and ok == int(metric <= bound) and high == int(den >= 64),
            f"reliability {op, a, b, strict, mid, den} {metric, expected, ok, high}",
        )
        _require(e.read(corr + 0x104, 30) == e.read(stats, 30), "real copy")
        publish(0, [op, 2] if op in (0, 1) else [2])
        _require(read(2)[:2] == [high, ok], "reliability to slot 2")
        return [metric, high, ok]

    variants = {
        "base": (0, 0, 0, 0),
        "type6": (6, 0, 0, 0),
        "flag_a": (0, 1, 0, 0),
        "flag_b": (0, 0, 1, 0),
        "strict": (0, 0, 0, 1),
        "strict_type6_ab": (6, 1, 1, 1),
    }
    values = (8, 9, 16, 17, 32, 33)
    flags = {
        name: [check_reliability(*args, v + 3, 64)[2] for v in values] for name, args in variants.items()
    }
    controls_out = [[d] + check_reliability(0, 0, 0, 0, 19, d) for d in (0, 32, 63, 64, 128)]
    _require(check_reliability(0, 0, 0, 0, 2, 64) == [0, 1, 1], "clipped score")
    result["reliability"] = {"metric": list(values), "ok": flags, "den_metric_high_ok": controls_out}
    for addr in (0x52CCD448, 0x52CCD9A8, 0x52CCD704):
        del e.watch[addr]

    # Type 7: first pass caches a full packet at proc+0x50. On pass two
    # the selector at 0x52cd9128 returns 7 with these predictor flags.
    e.w8(0x54523061, 7)
    e.w8(predictor + 0x34, 1)
    merged = []
    for high0, high1 in ((1, 0), (0, 1), (1, 1), (0, 0)):
        generate(0, 256, -71, high0, 1)
        publish(1, [])
        generate(1, 256, 10, high1, 0)
        publish(1, [0, 1, 2])
        _require(e.call(0x52CA7DAC, bank, candidate, 1) == 7, "paired type")
        rows = [read(k) for k in range(3)]
        _require(
            rows == [[high0, 1, -71], [high1, 0, 10], [max(high0, high1), int(high0 > high1), -30]],
            "paired slots",
        )
        merged.append([high0, high1, rows[2][1]])
    result["type7"] = {"signed_by_slot": [-71, 10, -30], "high0_high1_ok2": merged}

    # Separate re-evaluation at 0x52cd1d20: force only the type request
    # service to 7. The ARM caller tests both records, then optionally
    # overwrites slot 2 via SetSignDefocusStore at 0x52cd1fdc.
    e.w8(0x54523061, 255)
    e.w32(0x545E2790, e.alloc(0x1100))
    e.w32(0x545F6660, proc)
    e.w8(predictor + 0x35, 1)
    e.stubs[0x52CD9B14] = 7
    boundary = []
    for diff in (59, 60, 61):
        for op, shift in ((0, -71), (1, -71 + diff)):
            generate(op, 256, shift, 1, 1)
            publish(0, [op, 2])
        before = read(2)[2]
        writes = []
        e.watch[0x52CAA10C] = lambda c, writes=writes: writes.append((c.reg("lr"), c.r32(c.reg("sp"))))
        e.call(0x52CD1D20, obj, candidate, limit=12000)
        after = read(2)[2]
        _require(writes == ([(0x52CD1FE0, 2)] if diff <= 60 else []), "overwrite gate")
        _require(before == -71 + diff and after == (-41 if diff <= 60 else before), "mean boundary")
        boundary.append([diff, before, after])
    result["recheck_diff_before_after"] = boundary
    _require(not e.asserts and not e.bad_access, "assertions or memory")
    return result
