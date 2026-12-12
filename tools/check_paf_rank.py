"""Exercise the K-3 III PAF fallback scorer with synthetic records.

Replay the original ARM scorer, including all of its record accessors.
No sensor stream, lens activation or menu mapping is inferred.
"""

from collections import Counter
from hashlib import sha256
from struct import pack


def require(ok, label):
    if not ok:
        raise ValueError("PAF rank: " + label)


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    bank, service, area, obj, bias = (
        e.alloc(n) for n in (0x700, 0x900, 0x80, 0x1000, 4)
    )
    e.w32(0x545E3D88, bank)
    e.w32(0x545F0410, service)
    records = [e.alloc(0xB00) for _ in range(207)]
    for i, rec in enumerate(records):
        e.w32(bank + 0x28 + 4 * i, rec)
        e.w32(service + 0x40 + 4 * e.r8(0x538F356C + i), area)

    # Stream 1, slot 2. The LPF subrecord index defaults to zero.
    def configure(
        i,
        *,
        run=1,
        predict=1,
        disable=0,
        reliable=1,
        all_ok=0,
        contrast=1,
        bottom=0,
        lpf=1,
        saturated=0,
        gradation=0,
        metric=8,
    ):
        rec = records[i]
        for offset, value in (
            (4, run),
            (6, disable),
            (0x2EC, predict),
            (0x2ED, all_ok),
            (0x7F9, reliable),
            (0x7F8, contrast),
            (0x7FD, bottom),
            (0x895, lpf),
            (0x74, saturated),
            (0x1B9, gradation),
        ):
            e.w8(rec + offset, value)
        e.u.mem_write(rec + 0x800, pack("<H", metric))

    e.w8(0x545F6672, 1)
    e.w8(0x545F6674, 1)
    e.w8(0x54523066, 12)

    def score(i, repeat=0):
        e.w32(bias, 0)
        rank = e.call(0x52CC3078, obj, i, bias, repeat, limit=5000)
        return [rank, int.from_bytes(e.read(bias, 4), "little", signed=True)]

    # Score the same samples with the repeat argument clear and set.
    results = {}
    cases = [
        ("baseline", {}, [1, 0], [0, 0]),
        ("not_running", {"run": 0}, [255, 0], [255, 0]),
        ("no_prediction", {"predict": 0}, [255, 0], [255, 0]),
        ("disabled", {"disable": 1}, [255, 0], [255, 0]),
        ("metric_9", {"metric": 9}, [2, 0], [0, 0]),
        ("metric_12", {"metric": 12}, [2, 0], [0, 0]),
        ("metric_13", {"metric": 13}, [2, 0], [1, 52]),
        ("reliability_off", {"reliable": 0}, [4, 0], [2, 52]),
        ("predict_all_low_contrast", {"all_ok": 1, "contrast": 0}, [3, 0], [0, 0]),
        ("bottom_lpf_ng", {"bottom": 1}, [9, 0], [8, 0]),
        ("lpf_off", {"lpf": 0}, [1, -156], [1, -156]),
        ("gradation", {"gradation": 1}, [1, -156], [1, -156]),
        ("saturation", {"saturated": 1}, [1, -52], [1, -52]),
        ("saturation_9", {"saturated": 1, "metric": 9}, [6, 0], [5, 0]),
        ("saturation_9_area4", {"saturated": 1, "metric": 9}, [7, 0], [5, 0]),
    ]
    for label, inputs, normal, repeat in cases:
        configure(12, **inputs)
        e.w8(area + 0x1A, 4 if label.endswith("area4") else 0)
        pair = [score(12), score(12, 1)]
        require(pair == [normal, repeat], label)
        results[label] = pair
    e.w8(area + 0x1A, 0)
    # The two global switches condition checks of reliability and contrast.
    for flag, inputs in [
        (0x545F6672, {"reliable": 0}),
        (0x545F6674, {"all_ok": 1, "contrast": 0}),
    ]:
        configure(12, **inputs)
        e.w8(flag, 0)
        require(score(12) == [1, 0], "global control")
        e.w8(flag, 1)
    counts = Counter()
    for i in range(207):
        configure(i)
        e.w8(0x54523066, 208)
        normal = 2 if 135 <= i < 197 else 1
        require(score(i) == score(i, 1) == [normal, 0], "nonmatching ID")
        counts[normal] += 1
        e.w8(0x54523066, i)
        require(score(i) == [normal, 0] and score(i, 1) == [0, 0], "matching ID")
        configure(i, run=0)
    # Use the original whole ranker including all service lookups.
    settings, options, order, out = (e.alloc(n) for n in (0x200, 0x1000, 0x100, 4))
    e.w32(service + 0x10, settings)
    e.w8(settings + 0xA1, 12)
    e.w32(settings + 0xA4, 1)
    e.w8(settings + 0x19, 1)
    e.w8(0x54523060, 0)
    e.w8(0x54523066, 208)
    e.w32(0x545E2790, options)
    e.u.mem_write(order, pack("<HH", 12, 102))
    e.w32(0x54522FBC + 4 * 12, order)

    def rank(enabled, disable=0):
        e.u.mem_write(options + 0xFBC, bytes([0, 0, disable, enabled]))
        e.call(0x52CC39C4, obj, out, limit=90000)
        return list(e.read(out, 3))

    configure(12)
    configure(26, reliable=0)
    control = [rank(0), rank(1), rank(1, 1)]
    require(
        control == [[12, 26, 208], [26, 12, 208], [12, 208, 208]],
        "F2.8 preference from records",
    )
    configure(26, predict=0)
    require(rank(1) == [12, 208, 208], "no predictor fallback")
    configure(12, run=0)
    require(rank(1) == [208] * 3, "both invalid")
    # Re-enter the caller at the first instruction after the provisional
    # selector. Stop after the caller has resolved its first choice, before
    # any downstream rejection/retry loop. At 0x52ce7718/7784 R6 was
    # set to FP-0x2c and then pre-decremented by 0x430.
    frame = e.alloc(0x600) + 0x580
    caller = e.alloc(0x1000)
    e.w32(0x545EEC34, obj)

    def set_reg(c, reg, value):
        c.u.reg_write(getattr(c._reg, "UC_ARM_REG_" + reg), value)

    def enter(c):
        set_reg(c, "R11", frame)
        set_reg(c, "R5", caller)
        set_reg(c, "R6", frame - 0x45C)

    calls = []
    e.watch[0x52CE7CFC] = enter
    e.watch[0x52CC39C4] = lambda c: calls.append(c.reg("r1"))
    e.watch[0x52CE7B18] = lambda c: set_reg(c, "PC", fw.STOP)
    e.w8(options + 0xFBE, 0)
    e.w8(options + 0xFBF, 1)
    handoff = {}
    configure(26)
    for label, change in (
        ("accepted", {}),
        ("unreliable", {"reliable": 0}),
        ("gradation", {"gradation": 1}),
        ("lpf_off", {"lpf": 0}),
        ("empty", {}),
    ):
        configure(12, **change)
        calls.clear()
        pair = [208, 208] if label == "empty" else [12, 26]
        e.u.mem_write(caller + 0x1C5, bytes(pair))
        e.u.mem_write(frame - 0x468, bytes([208] * 4))
        e.call(0x52CE7CFC, limit=95000)
        observed = list(e.read(caller + 0x1C5, 2))
        handoff[label] = [len(calls), observed, list(e.read(frame - 0x468, 3))]
        accepted = label == "accepted"
        require(calls == ([] if accepted else [frame - 0x468]), "fallback entry")
        require(
            handoff[label]
            == (
                [0, [12, 26], [12, 26, 208]]
                if accepted
                else [1, [26, 208], [26, 12, 208]]
            ),
            "caller handoff",
        )
    require(not e.stubs and not e.asserts and not e.bad_access, "emulator checks")
    return {
        "caller_range": ["0x52ce7cfc", "0x52ce7b18"],
        "handoff_columns": ["ranker_calls", "caller_pair", "working_list"],
        "handoff_f28_preferred": handoff,
        "scorer": "0x52cc3078",
        "ranker": "0x52cc39c4",
        "baseline_counts": {str(k): v for k, v in counts.items()},
        "id_controls": 207 * 4,
        "columns": ["regular", "matching_id_and_argument_1"],
        "pair": ["rank", "adjustment"],
        "cases": results,
        "control_off_on_on_disabled": control,
        "scope": "Synthetic stream 1 slot 2, isolated mode settings, no function stubs. A returned rank of 255 skips a candidate. 208 denotes an empty ID. Caller stops before further checks. No lens or physical AF conclusion.",
    }
