"""Replay PAF candidate retries and the decision after a synthetic type-3 result.

Uses the original K-3 III 2.20 ARM caller, operation checks, record accessors,
packet backup/restore and comparisons. Only the recalculation service is
substituted on these paths. No lens or camera hardware is involved.
"""

from hashlib import sha256
from itertools import product
from struct import pack


def require(ok, label):
    if not ok:
        raise ValueError("PAF retry: " + label)


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    bank, obj, proc, opts, status, frame, corr = (
        e.alloc(n) for n in (0x700, 0x400, 0x800, 0x1000, 4, 0x700, 0x1200)
    )
    frame += 0x650
    e.w32(0x545E3D88, bank)
    e.w32(0x545F6660, proc)
    e.w32(0x545E2790, opts)
    e.w32(0x545EEC34, obj)
    e.w32(proc + 0x10, corr)
    e.w8(0x54523061, 255)
    ids = [12, 26, 10]
    records = {i: e.alloc(0xB00) for i in ids + [134, 135]}
    for i, p in records.items():
        e.w32(bank + 0x28 + 4 * i, p)

    def setup(i, op, x, y, predictors=3, gradation=0, reliable=7):
        p = records[i]
        e.u.mem_write(p, bytes(0xB00))
        e.w8(p + 14, op)
        for k, v in enumerate((x, y, x if op == 0 else y)):
            e.w8(p + 0x254 + 0x4C * k, (predictors >> k) & 1)
            e.w8(p + 0x81 + 0x9C * k, (gradation >> k) & 1)
            e.w8(p + 0x371 + 0x244 * k, (reliable >> k) & 1)
            e.w32(p + 0xA08 + 0x24 * k, v)

    calls, checks, visits, writes = [], [], [], []
    z = 5

    def recalc(c):
        i = c.reg("r1")
        require((c.reg("r0"), c.reg("r2"), c.reg("r3")) == (proc, 3, 3), "request")
        calls.append(i)
        c.w8(records[i] + 14, 3)
        c.w32(records[i] + 0xA50, z)
        return 0

    e.stubs[0x52CDB3F8] = recalc

    def enter(c):
        c.u.reg_write(c._reg.UC_ARM_REG_R5, obj)
        c.u.reg_write(c._reg.UC_ARM_REG_R6, frame - 0x468)
        c.u.reg_write(c._reg.UC_ARM_REG_R11, frame)

    e.watch[0x52CE7CCC] = enter
    e.watch[0x52CE7BB4] = lambda c: c.u.reg_write(c._reg.UC_ARM_REG_PC, fw.STOP)
    e.watch[0x52CD1D20] = lambda c: visits.append(c.reg("r1"))
    e.watch[0x52CC2250] = lambda c: checks.append(c.reg("r1"))

    e.watch[0x52CE7BB0] = lambda c: writes.append(c.reg("r3"))

    # Inject only the ranked list, starting at the ranker's return site.
    # Micro-contrast in slot 2 requests type 3 without the type selector.
    def select(order, bad, gradation=0, hold=0, clear=0, control=255):
        writes.clear()
        visits.clear()
        checks.clear()
        calls.clear()
        e.w8(opts + 0xFC0, clear)
        e.w8(0x54523061, control)
        for j, i in enumerate(order):
            if i == 208:
                break
            setup(
                i,
                0,
                -10,
                20,
                gradation=gradation if j == 0 else 0,
                reliable=3 if i in bad else 7,
            )
            e.w8(records[i] + 0x7C3, 1)
            e.w8(records[i] + 11, hold if j == 0 else 0)
            e.u.mem_write(records[i] + 0x7D4, pack("<h", -21))
        e.u.mem_write(frame - 0x468, bytes(order))
        e.w32(frame - 0x480, status)
        e.w32(status, 0xFFFF)
        e.call(0x52CE7CCC, limit=90000)
        require(
            writes == ([] if e.r32(status) == 0xFFFF else [status]),
            "status destination",
        )
        if calls:
            require(e.read(corr + 0xB4, 4) == pack("<hh", -42, 2), "shift scale")
        return e.r8(obj + 0x1C5), e.r32(status)

    rows = []
    for count in (1, 2, 3):
        order = ids[:count] + [208] * (3 - count)
        for n in range(count + 1):
            chosen, result = select(order, ids[:n])
            require(visits == order[: n + 1], "retry order")
            require(checks == calls == ids[: min(n + 1, count)], "eligibility")
            expected = (ids[n], 0) if n < count else (ids[0], 0xFFFF)
            require((chosen, result) == expected, "first valid or initial ID")
            rows.append([count, n, chosen, result != 0xFFFF])
    for mask in range(8):
        require(
            select(ids, [], gradation=mask) == (26 if mask else 12, 0),
            "type 3 gradation in any slot",
        )
    for i in (134, 135):
        require(select([i, 26, 10], [i]) == (26 if i == 134 else 135, 0), "ID edge")
        require(checks == ([134, 26] if i == 134 else []), "second check edge")
        require(
            calls == ([134, 26] if i == 134 else [135]), "recalculation before edge"
        )
    for flags in ({"hold": 1}, {"clear": 1}, {"control": 0}, {"control": 254}):
        require(
            select(ids, [12], **flags) == (12, 0) and not calls and not checks,
            "retry bypass",
        )
    e.w8(0x54523061, 255)

    # Independently call the second check with the original types 0/1,
    # not the type 3 produced in the caller fixture above.
    p = records[12]

    def decide():
        calls.clear()
        decision = e.call(0x52CC2250, obj, 12, status, limit=30000)
        return (
            decision,
            e.r32(status),
            e.r8(p + 14),
            int.from_bytes(e.read(p + 0xA50, 4), "little", signed=True),
        )

    gate_cases = 0
    for pr, gr, delta in product(range(4), range(4), (0, 19, 20, -19, -20)):
        setup(12, 0, 0, delta, predictors=pr, gradation=gr)
        decide()
        request = pr in (1, 2) or (pr == 3 and (gr == 3 or abs(delta) >= 20))
        require(calls == ([12] if request else []), "recalculation gate")
        gate_cases += 1

    # Both predictors and all reliability bits set, no gradation.
    # Compare floor percentages to the caller's status and reread slot 2.
    # Here the reliability metrics are equal. The lower signed value wins
    # in a pair, with the input preferred over the new value for a tie.
    boundaries = []
    ratio_cases = 0
    for op, (x, y) in product((0, 1), ((0, 100), (103, 0), (-43, 60), (62, -38))):
        span = abs(x - y)
        probes = {x, y, (x + y) // 2}
        for anchor in (x, y):
            for sign in (-1, 1):
                for percent in (30, 31, 69, 70, 99, 100, 101):
                    probes.add(anchor + sign * (span * percent // 100))
        for z in sorted(probes):
            setup(12, op, x, y)
            a, b = (100 * abs(z - v) // span for v in (x, y))
            if a <= 30 and b >= 70:
                code, other = 0x30, 0
            elif b <= 30 and a >= 70:
                code, other = 0x40, 1
            elif a < 100 and b > 100:
                code, other = 0x50, 0
            elif b < 100 and a > 100:
                code, other = 0x60, 1
            else:
                code, other = 0x70, 3
            chosen = other if other != 3 and (x, y)[other] <= z else 3
            value = z if chosen == 3 else (x, y)[chosen]
            actual = decide()
            require(
                calls == [12] and actual == (0, code + op + 1, chosen, value),
                f"relative position {op, x, y, z, actual}",
            )
            if (x, y, op) == (0, 100, 0) and z in (-99, 30, 31, 69, 70, 131, 200):
                boundaries.append([z, actual[1], chosen, value])
            ratio_cases += 1

    # Isolate the pair comparator. For two reliable equal-gradation slots,
    # metrics break the tie only for a gap below 10.
    pair_cases = 0
    for flags, gr, delta, (ma, mb) in product(
        range(4), range(4), (-10, -9, 0, 9, 10), ((7, 8), (8, 8), (9, 8))
    ):
        setup(12, 0, -4, -4 + delta, gradation=gr, reliable=flags)
        for k, metric in enumerate((ma, mb)):
            e.u.mem_write(p + 0x378 + 0x244 * k, pack("<H", metric))
        if flags in (1, 2):
            winner = flags - 1
        elif flags == 0:
            winner = int(mb < ma)
        elif gr in (1, 2):
            winner = 2 - gr
        elif abs(delta) < 10 and ma != mb:
            winner = int(mb < ma)
        else:
            winner = int(delta < 0)
        require(e.call(0x52CC206C, obj, 12, 0, 1, limit=5000) == winner, "pair choice")
        pair_cases += 1

    require(not e.asserts and not e.bad_access, "emulator status")
    return {
        "caller": ["0x52ce7ccc", "0x52ce7bb4"],
        "checks": ["0x52cd1d20", "0x52cc2250"],
        "ranked_ids": ids,
        "retry_columns": ["count", "failing_prefix", "chosen", "status_updated"],
        "retries": rows,
        "type3_gradation_masks": 8,
        "second_check_edge": [134, 135],
        "request_gate_cases": gate_cases,
        "ratio_cases": ratio_cases,
        "type0_slots": [0, 100],
        "ratio_columns": ["new", "status", "type_out", "value_out"],
        "ratio_examples": boundaries,
        "pair_comparator": "0x52cc206c",
        "pair_cases": pair_cases,
        "scope": "Synthetic list and records. Type-3 result supplied at 0x52cdb3f8. Separate tests enter the second check with types 0/1. No inferred lens movement.",
    }
