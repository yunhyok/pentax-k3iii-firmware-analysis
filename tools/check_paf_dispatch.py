"""Check K-3 III 2.20 PAF sample windows and the type-3 retry service.

Run original record constructors, input accessors and dispatch through
normal return. Supply small synthetic 16-bit samples, no camera capture.
"""

from collections import Counter
from hashlib import sha256
from struct import pack, unpack


def require(ok, label):
    if not ok:
        raise ValueError("PAF dispatch: " + label)


def filtered(a, b=None):
    """Reference for small inputs, processor +0x31 clear, area field zero."""
    if b is None:
        v = a
        left, right = 2 * a[0], 2 * a[-1]
    else:
        v = [x for pair in zip(a, b) for x in pair]
        left, right = a[0] + b[0], a[-1] + b[-1]
    inner = [(x + 2 * y + z) // 2 for x, y, z in zip(v, v[1:], v[2:])]
    return [left, *inner, right]


def verify(decoded: bytes) -> dict:
    import k3iii_tuning_emulator as fw

    rtos = decoded[fw.RTOS_OFFSET : fw.RTOS_OFFSET + fw.RTOS_SIZE]
    require(sha256(rtos).hexdigest() == fw.RTOS_SHA256, "RTOS SHA-256")
    e = fw.Emulator(rtos)
    bank, proc, tr, svc, src, buf, area = (
        e.alloc(n) for n in (0x800, 0x11000, 0x11000, 0x800, 0x3000, 0x4000, 0x200)
    )
    e.w32(0x545E3D88, bank)
    e.w32(proc + 0x20, bank)
    e.w32(proc + 0x28, svc)
    e.w32(proc + 0x1C, tr)
    e.w32(tr + 0x10, proc)
    e.w32(svc + 0x38, src)
    e.w32(src + 4, buf)
    for k in (4, 8, 12, 0x10, 0x14, 0x18, 0x24):
        e.w32(proc + k, e.alloc(0x11000))
    e.w32(tr + 0xC, e.r32(proc + 0x14))
    e.w32(svc + 0x10, e.alloc(0x200))
    e.w32(0x545F0410, svc)
    e.w32(e.r32(proc + 0x14) + 4, svc)
    e.w32(e.r32(proc + 8) + 0xC, proc)
    e.w32(area + 0x10, 256)
    aux = e.alloc(0x1000)
    e.w32(svc + 0xC, aux)
    e.w32(aux + 0x10, e.alloc(0x10000))

    # Recover lengths through the same record used by the service.
    # Collect addresses in units of 16-bit samples relative to the buffer.
    records = []
    windows = []
    lengths = []
    for i in range(207):
        rec = e.alloc(0xC00)
        records.append(rec)
        e.w32(bank + 0x28 + 4 * i, rec)
        e.w32(bank + 0x364 + 4 * i, e.alloc(0xC00))
        e.w32(svc + 0x40 + 4 * e.r8(0x538F356C + i), area)
        e.call(0x52CD8038, rec, i, limit=80000)
        require(e.call(0x52CD7FAC, rec, limit=400) == 1, "populate")
        n = e.call(0x52CA6250, bank, i, 0, limit=500)
        require(n == e.r8(0x5388E460 + i), "length source")
        lengths.append(n)
        offsets = [
            e.call(r, svc, i, ch, limit=3000) - buf
            for ch in (0, 1)
            for r in (0x52CAA954, 0x52CAA95C)
        ]
        require(all(v >= 0 and v % 2 == 0 for v in offsets), "sample alignment")
        windows.append(tuple(v // 2 for v in offsets))

    full = sorted(range(180, 197), key=lambda i: windows[i][0])
    cursor = 0
    for i in full:
        x, y, _, _ = windows[i]
        require((x, y) == (cursor, cursor + lengths[i]), "partition")
        cursor += 2 * lengths[i]
    require(
        cursor == 2484 and [lengths[i] for i in full] == [96] * 5 + [44] * 3 + [70] * 9,
        "paired spans",
    )
    counts = Counter()
    for i, (x, y, u, v) in enumerate(windows):
        require((u, v) == (x + cursor, y + cursor), "second set")
        parents = [
            j
            for j in full
            if windows[j][0] <= x
            and x + lengths[i] <= windows[j][1]
            and y - x == lengths[j]
        ]
        require(len(parents) == 1, "unique parent")
        horizontal = e.call(0x52CA6040, bank, i, limit=300)
        fast = e.call(0x52CA5FF4, bank, i, limit=300)
        require(
            y - x == (44 if fast else 96 if horizontal else 70), "direction and F2.8"
        )
        counts[y - x] += 1
    require(counts == {96: 75, 44: 15, 70: 117}, "group sizes")
    require(len(set(zip(windows, lengths))) == 207, "unique ranges")

    # Non-identical sequences on the two sets. Observe the complete
    # output of 0x52cd0470 at the next consumer without replacing it.
    samples = [
        10 + ((j * 7 + j * j * 13 + (j // cursor) * 5) % 37) for j in range(2 * cursor)
    ]
    e.u.mem_write(buf, pack(f"<{len(samples)}H", *samples))
    passes, slots, requests = [], [], []

    def observe(c):
        op = c.r8(rec + 14)
        passes.append(op)
        size = c.reg("r3")
        require(c.r8(proc + 0x31) == 0 and c.r8(proc + 0x3C) == 0, "filter controls")
        for ch in (0, 1):
            out = list(unpack(f"<{size}H", c.read(c.reg("r" + str(1 + ch)), size * 2)))
            x, y = windows[i][ch], windows[i][ch + 2]
            a, b = samples[x : x + n], samples[y : y + n]
            target = filtered(a, b) if op == 3 else filtered((a, b)[op])
            require(out == target, f"sample mismatch {i}, {op}, {ch}")

    e.watch[0x52CC61F8] = observe
    e.watch[0x52CA9ECC] = lambda c: slots.append(c.r32(c.reg("sp")))
    e.watch[0x52CDB3F8] = lambda c: requests.append(
        [c.reg("r1"), c.reg("r2"), c.reg("r3")]
    )
    routes = {0: [0], 1: [1], 2: [0, 1], 3: [3], 7: [0, 1]}
    cases = [0, 12, 25, 135, 153, 180, 185, 188]
    require({lengths[i] for i in cases} == set(lengths), "all observed lengths")
    compared = 0
    for i in cases:
        rec, n = records[i], lengths[i]
        for requested, want in routes.items():
            passes.clear()
            slots.clear()
            e.w8(rec + 14, 4)
            e.call(0x52CDB3F8, proc, i, 3, requested, limit=200000)
            require(
                passes == want and slots == ([] if requested == 3 else want),
                "pass sequence",
            )
            require(e.r8(rec + 14) == 4 and e.r8(proc + 0x2C) == 0, "restored type")
            compared += 2 * n * (2 if requested == 3 else len(want))

    # Enter the retry itself. The request reaches the real dispatcher,
    # but this fixture does not produce a replacement slot-2 packet.
    e.w32(0x545E2790, e.alloc(0x1200))
    e.w32(0x545F6660, proc)
    require(e.r8(0x54523061) == 255, "initial retry control")
    retry = []
    for i in (12, 135):
        rec, n = records[i], lengths[i]
        e.w8(rec + 14, 0)
        e.w8(rec + 0x7C3, 1)
        e.w8(rec + 0x7F9, 1)
        e.w32(rec + 0xA50, 12345)
        passes.clear()
        slots.clear()
        requests.clear()
        code = e.call(0x52CD1D20, proc, i, limit=250000)
        require(
            requests == [[i, 3, 3]] and passes == [3] and not slots, "retry request"
        )
        require(e.r8(rec + 14) == 0 and e.r32(rec + 0xA50) == 12345, "original slot")
        retry.append([i, code])
    require(retry == [[12, 1], [135, 0]], "return values")
    require(not e.asserts and not e.bad_access, "emulator status")
    return {
        "input_accessors": ["0x52caa954", "0x52caa95c"],
        "samples_per_set": cursor,
        "sets_tested": 2,
        "full_windows_in_address_order": full,
        "candidates_by_pair_spacing": {str(k): counts[k] for k in (96, 44, 70)},
        "length_histogram": {str(k): v for k, v in sorted(Counter(lengths).items())},
        "dispatch": "0x52cdb3f8",
        "processing": "0x52cd0470",
        "consumer": "0x52cc61f8",
        "test_ids": cases,
        "request_to_passes": {str(k): v for k, v in routes.items()},
        "service_calls": len(cases) * len(routes),
        "output_samples_compared": compared,
        "retry_id_return": retry,
        "scope": "Synthetic samples and state, original service and filters. No slot-2 update in these retry cases. Physical sensor layout unverified. See paf_service for separate ramps producing a replacement.",
    }
