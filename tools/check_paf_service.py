"""Recheck representative PAF candidates from two pairs of ramps to slot 2 in one ARM call per case.

The state and inputs are synthetic. Use original conversion parameters from
the record initializer. The short temperature path is selected by the fixture.
"""

from hashlib import sha256
from struct import pack, unpack

PATH = [
    0x52CDB3F8,
    0x52CD0470,
    0x52CC61F8,
    0x52CDEBFC,
    0x52CDE650,
    0x52CCF580,
    0x52CDAE2C,
]


def require(ok, label):
    if not ok:
        raise ValueError("PAF service: " + label)


def signed(x):
    return x - (1 << 32) if x >= 1 << 31 else x


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    rows = [trial(rtos, i) for i in (0, 12, 26, 28, 135, 153, 180, 185, 188)]
    require(
        [r["group"] for r in rows]
        == [
            "horizontal",
            "horizontal",
            "F2.8",
            "vertical",
            "horizontal",
            "vertical",
            "horizontal",
            "F2.8",
            "vertical",
        ],
        "independent directions",
    )
    return {
        "entry": "0x52cd1d20",
        "path": [hex(a) for a in PATH],
        "temperature_inputs": [15, 25, 35],
        "candidates": rows,
        "replacements": len(rows) * 12,
        "flat_controls": len(rows) * 12,
        "scope": "Original type-3 service with synthetic ramps and flat controls. "
        "Temperature supplied, synchronization bypassed. No physical units inferred.",
    }


def trial(rtos, i, probes=None):
    import k3iii_tuning_emulator as fw

    e = fw.Emulator(rtos)
    bank, proc, tr, svc, src, buf, area, rec = (
        e.alloc(n)
        for n in (0x800, 0x11000, 0x11000, 0x800, 0x3000, 0x4000, 0x200, 0xC00)
    )
    e.w32(0x545E3D88, bank)
    e.w32(proc + 0x20, bank)
    e.w32(proc + 0x28, svc)
    e.w32(proc + 0x1C, tr)
    e.w32(tr + 0x10, proc)
    e.w32(svc + 0x38, src)
    e.w32(src + 4, buf)
    for k in (0x4, 0x8, 0xC, 0x10, 0x14, 0x18):
        e.w32(proc + k, e.alloc(0x11000))
    e.w32(tr + 0xC, e.r32(proc + 0x14))
    e.w32(svc + 0x10, e.alloc(0x200))
    e.w32(0x545F0410, svc)
    e.w32(e.r32(proc + 0x14) + 4, svc)
    e.w32(area + 0x10, 256)
    # Long windows query the state of shorter neighbours. Give each an
    # independent, inactive record and observe the unmodified state reader.
    aux = e.alloc(0x1000)
    e.w32(svc + 0xC, aux)
    e.w32(aux + 0x10, e.alloc(0x10000))
    for j in range(135):
        if j != i:
            e.w32(bank + 0x28 + 4 * j, e.alloc(0xC00))
    linked = set()
    e.watch[0x52CA78CC] = lambda c: linked.add(c.reg("r1"))
    e.w32(bank + 0x28 + 4 * i, rec)
    e.w32(bank + 0x364 + 4 * i, e.alloc(0xC00))
    e.w32(svc + 0x40 + 4 * e.r8(0x538F356C + i), area)
    e.call(0x52CD8038, rec, i, limit=80000)
    require(e.call(0x52CD7FAC, rec, limit=400) == 1, "record")
    n = e.call(0x52CA6250, bank, i, 0, limit=500)
    addresses = [
        e.call(r, svc, i, ch, limit=3000)
        for ch in [0, 1]
        for r in [0x52CAA954, 0x52CAA95C]
    ]
    corr = e.r32(proc + 0x10)
    cfg = e.alloc(0x3000)
    df = e.r32(proc + 0x18)
    contrast = e.r32(proc + 8)
    joint = e.alloc(0x2000)
    e.w32(proc + 0x24, joint)
    ctl = e.alloc(0x500)
    temp = e.alloc(0x2000)

    def links(obj, pairs):
        for off, v in pairs.items():
            e.w32(obj + off, v)

    links(bank, {0x18: ctl, 0x10: temp, 0x6B4: e.alloc(0x100)})
    links(df, {4: cfg, 8: proc})
    e.w8(df + 12, 1)
    e.w32(cfg + 0x58, e.alloc(0x6000))
    links(
        joint,
        {
            8: cfg,
            12: temp,
            0x10: contrast,
            0x14: ctl,
            0x18: corr,
            0x1C: e.alloc(0x300),
            0x20: df,
            0x24: tr,
            0x28: bank,
            0x2C: proc,
            0x30: svc,
        },
    )
    links(tr, {4: contrast})
    links(contrast, {4: corr, 8: cfg, 0xC: proc})
    links(
        corr,
        {
            4: contrast,
            8: ctl,
            12: e.alloc(0x400),
            16: cfg,
            0x18: proc,
            0x1C: e.alloc(0x100),
        },
    )
    e.w8(ctl + 10, 1)
    e.w8(joint + 0x46, 1)
    common, access, data = e.alloc(0x1000), e.alloc(0x100), e.alloc(0x2400)
    e.w32(temp + 0x24, common)
    e.w32(common + 0x518, access)
    e.w32(access, data)
    e.stubs.update({0x530F1A68: 0, 0x530F1BBC: 0})
    e.w32(0x545E2790, temp)
    e.w32(0x545F6660, proc)

    scale = unpack("<H", e.read(rec + 16, 2))[0]
    slopes = unpack("<hh", e.read(rec + 36, 4))
    require(
        n == e.r8(0x5388E460 + i)
        and scale > 0
        and slopes == unpack("<hh", e.read(0x5388DC3C + i * 8, 4)),
        "candidate parameters",
    )
    fast = e.call(0x52CA5FF4, 0, i, limit=300)
    horizontal = e.call(0x52CA6040, 0, i, limit=300)
    group = "F2.8" if fast else "horizontal" if horizontal else "vertical"
    require(e.r8(0x54523061) == 255, "initial retry control")
    stages, trace, slots = [], [], []
    path = PATH
    for addr in path:
        e.watch[addr] = lambda c, addr=addr: stages.append(addr)
    e.watch[0x52CA9ECC] = lambda c: slots.append((c.reg("r2"), c.r32(c.reg("sp"))))
    for addr in [0x52CDE840, 0x52CDDF14, 0x52CDE7CC, 0x52CDE7E4]:
        e.watch[addr] = lambda c, addr=addr: trace.append(
            signed(c.reg("r1" if addr == 0x52CDE7E4 else "r0"))
        )
    outputs = []
    signals = [
        (-10, (15, 25, 35)),
        (0, (15, 25, 35)),
        (10, (15, 25, 35)),
        (25, (15, 25, 35)),
    ]
    if probes is not None:
        signals = [(bias, (t,)) for bias, t in probes]
    for step in (100, 0) if probes is None else (100,):
        for bias, readings in signals:
            row = []
            for t in readings:
                trace.clear()
                stages.clear()
                slots.clear()
                e.w8(rec + 14, 0)
                e.w8(rec + 0x7C3, 1)
                e.w8(rec + 0x7F9, 1)
                e.w32(rec + 0xA50, 12345)
                e.w8(rec + 0x2EC, 1)
                for j, w in enumerate(addresses):
                    v = [
                        500 + step * k + (step // 2) * (j // 2) + bias * (j % 2)
                        for k in range(n)
                    ]
                    e.u.mem_write(w, pack(f"<{n}H", *v))
                e.u.mem_write(data + 0x60, pack("<f", t))
                code = e.call(0x52CD1D20, proc, i, limit=500000)
                value = signed(e.call(0x52CAA160, bank, i, 1, 2, limit=2000))
                state = e.r8(proc + 0x2C), e.r8(rec + 14), value
                require(code == int(i < 135), "caller return")
                if not step:
                    require(
                        stages == path[:3] + path[-1:] and not trace and not slots,
                        "flat path",
                    )
                    require(state == (0, 0, 12345), "unchanged slot")
                    continue
                # Half-step staggering gives a ramp of step/2 before filtering.
                # The two filtered ramps have a relative offset of 2*bias.
                pos = int(-512 * bias / step)
                correction = int(abs(10 * t - 250) * slopes[int(t >= 25)] / 320)
                shift = pos + correction
                expected = (1 if shift >= 0 else -1) * (
                    (abs(shift) * scale + 256) // 512
                )
                require(stages == path and slots == [(i, 2)], "service and slot")
                require(
                    trace == [pos, 10 * t, correction, shift], "intermediate values"
                )
                require(state == (1, 3, expected), "slot replacement")
                row.append(value)
            if step:
                outputs.append([bias, *row])
    require(not e.asserts and not e.bad_access, "emulator status")
    require(all(j < 135 for j in linked), "shorter records")
    return {
        "candidate": i,
        "group": group,
        "length_per_input": n,
        "bias_and_slot2": outputs,
        "other_states_read": len(linked),
        "return_code": code,
    }
